#include "scm_rpc.hpp"
#include "host.hpp"
#include "kernel_client.hpp"
#include "service_config.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <poll.h>
#include <sys/random.h>
#include <unistd.h>

namespace nt {
namespace {
// MS-SCMR, ncalrpc:[ntsvcs]. NDR context handles are attributes + UUID.
struct ScmContext {
    u32 attributes, id, tag, reserved[2];
    bool operator==(const ScmContext&) const = default;
};
static_assert(sizeof(ScmContext) == 20);
constexpr u32 invalid_handle = 6, access_denied = 5, insufficient = 122, more_data = 234;
constexpr u32 generic_read = 0x80000000, generic_all = 0x10000000, maximum_allowed = 0x02000000;
constexpr std::u16string_view proxy_name = u"WINHTTPAUTOPROXYSVC";

struct Request {
    std::span<const u8> bytes;

    template<typename T> bool take(T& value) {
        if (bytes.size() < sizeof(T)) return false;
        std::memcpy(&value, bytes.data(), sizeof(T));
        bytes = bytes.subspan(sizeof(T));
        return true;
    }

    bool name(std::u16string& value) {
        u32 maximum, offset, count;
        if (!take(maximum) || !take(offset) || !take(count) || offset || !count ||
            count > maximum || maximum > 257) return false;
        value.clear();
        for (u32 i = 0; i < count; ++i) {
            u16 ch;
            if (!take(ch) || (ch == 0) != (i + 1 == count)) return false;
            if (ch) value.push_back(ch);
        }
        u16 padding;
        return !(count & 1) || take(padding);
    }

    bool optional_name(std::u16string_view expected, bool& matches) {
        u32 pointer;
        std::u16string value;
        if (!take(pointer) || (pointer && !name(value))) return false;
        matches = !pointer || upcase(std::move(value)) == expected;
        return true;
    }
};

// Preserve the demand start expected by WinHTTP before its EPM lookup. Merely
// reading a registry entry never launches a PE or activates other listeners.
u32 demand_proxy() {
    u64 generation = 0;
    int fd;
    auto status = client().bootstrap(winhttp_endpoint, generation, fd);
    if (status == st::PENDING) {
        pollfd ready{fd, POLLIN, 0};
        int n = ::poll(&ready, 1, 11000);
        ::close(fd);
        if (n <= 0) return 1722;
        status = client().bootstrap(winhttp_endpoint, generation, fd);
    }
    return status == st::SUCCESS ? 0 : 1722;
}

using Status = std::array<u32, 9>;
Status service_status(const std::u16string& name, u32 type) {
    auto key = upcase(name);
    u32 pid = 0;
    if (key == proxy_name) pid = client().endpoint_pid(winhttp_endpoint);
    else if (key == u"DNSCACHE" || key == u"RPCEPTMAPPER") {
        auto kind = key == u"DNSCACHE" ? ServiceKind::DnsResolver : ServiceKind::EndpointMapper;
        for (const auto& ep : endpoints)
            if (ep.service == kind) pid = client().endpoint_pid(ep.name);
    }
    return {type, pid ? 4u : 1u, 0, 0, 0, 0, 0, pid, 0};
}

// QUERY_SERVICE_CONFIGW has five deferred string pointers on the NDR32 wire.
// The caller allocates the native x64 structure, not the 36-byte wire prefix.
NTSTATUS query_config(const ServiceConfig& cfg, u32 size, u32 error, std::span<u8> out, u32& written) {
    std::u16string deps = cfg.dependencies;
    std::replace(deps.begin(), deps.end(), u'\0', u'/');
    if (!deps.empty()) deps += u'/';
    const std::u16string* strings[] = {&cfg.image, &cfg.group, &deps, &cfg.account, &cfg.display};
    u32 needed = 64;
    for (auto str : strings) needed += (str->size() + 1) * 2;
    if (!error && needed > 8192) error = 13; // Outside MS-SCMR's bounded configuration size.
    if (!error && size < needed) error = insufficient;
    u32 fields[9]{};
    if (out.size() < sizeof(fields) + 8) return st::BUFFER_TOO_SMALL;
    written = sizeof(fields);
    if (!error) {
        fields[0] = cfg.type;
        fields[1] = cfg.start;
        fields[2] = cfg.error_control;
        fields[5] = cfg.tag;
        constexpr unsigned slots[] = {3, 4, 6, 7, 8};
        for (unsigned i = 0; i < std::size(strings); ++i) {
            auto& str = *strings[i];
            u32 count = str.size() + 1;
            u32 header[] = {count, 0, count};
            u32 padded = (count * 2 + 3) & ~3u;
            if (out.size() - written < sizeof(header) + padded + 8) return st::BUFFER_TOO_SMALL;
            fields[slots[i]] = 0x20000 + 4 * i;
            std::memcpy(out.data() + written, header, sizeof(header));
            written += sizeof(header);
            std::memset(out.data() + written, 0, padded);
            std::memcpy(out.data() + written, str.data(), str.size() * 2);
            written += padded;
        }
    }
    std::memcpy(out.data(), fields, sizeof(fields));
    u32 tail[] = {error == insufficient ? needed : 0, error};
    std::memcpy(out.data() + written, tail, sizeof(tail));
    written += sizeof(tail);
    return st::SUCCESS;
}

NTSTATUS enumerate(Request& req, bool extended, u32 error, std::span<u8> out, u32& written) {
    u32 level = 0, types, states, size, resume_ptr, resume = 0, group_ptr = 0;
    std::u16string group;
    if ((extended && !req.take(level)) || !req.take(types) || !req.take(states) || !req.take(size) ||
        !req.take(resume_ptr) || (resume_ptr && !req.take(resume)) ||
        (extended && (!req.take(group_ptr) || (group_ptr && !req.name(group)))) || !req.bytes.empty() ||
        size > 256 * 1024) return st::INVALID_PARAMETER;
    u32 padded = (size + 3) & ~3u;
    if (padded + 24 > out.size()) return st::BUFFER_TOO_SMALL;
    if (!error && level) error = 124;
    if (!error && (!types || !states || states > 3)) error = 87;
    std::vector<ServiceConfig> services;
    if (!error) error = list_services(services);
    group = upcase(std::move(group));
    auto data = out.data() + 4;
    std::memset(data, 0, padded);
    std::memcpy(out.data(), &size, 4);
    u32 count = 0, needed = 0, next = 0, end = size & ~1u;
    // NDR32 offsets are DWORDs. Reserve space for the client's x64 pointer expansion.
    const u32 stride = extended ? 44 : 36;
    const u32 native_stride = extended ? 56 : 48;
    // Pack strings backwards so that only complete rows are ever returned.
    for (size_t i = resume; i < services.size() && (!error || error == more_data); ++i) {
        auto& cfg = services[i];
        if (!(cfg.type & types) || (group_ptr && upcase(cfg.group) != group)) continue;
        auto status = service_status(cfg.name, cfg.type);
        if (!(states & (status[1] == 1 ? 2 : 1))) continue;
        u32 bytes = native_stride + (cfg.name.size() + cfg.display.size() + 2) * 2;
        if (error == more_data || bytes > end - count * native_stride) {
            if (!error) next = i;
            error = more_data;
            needed += bytes;
            continue;
        }
        auto row = data + count++ * stride;
        auto store = [&](const std::u16string& str, u32 offset) {
            end -= (str.size() + 1) * 2;
            std::memcpy(data + end, str.c_str(), (str.size() + 1) * 2);
            std::memcpy(row + offset, &end, 4);
        };
        store(cfg.name, 0);
        store(cfg.display, 4);
        std::memcpy(row + 8, status.data(), stride - 8);
    }
    u32 tail[] = {std::min(needed, 256u * 1024), count, resume_ptr, next, error};
    if (!resume_ptr) tail[3] = error;
    auto bytes = resume_ptr ? 20u : 16u;
    std::memcpy(data + padded, tail, bytes);
    written = 4 + padded + bytes;
    return st::SUCCESS;
}
} // namespace

ScmState::ScmState() {
    if (::getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce)) std::abort();
}

NTSTATUS ScmState::invoke(u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
    auto context = [&](u32 id) { return ScmContext{0, id, 0x53434d, {u32(nonce), u32(nonce >> 32)}}; };
    written = 0;
    Request req{input};
    ScmContext key{};
    u32 access = 0, error = 0;
    bool matches = false;
    Handle* handle = nullptr;
    ServiceConfig cfg;
    auto lookup = [&](bool service, u32 required) -> u32 {
        auto it = contexts.find(key.id);
        if (key != context(key.id) || it == contexts.end() || it->second.name.empty() == service)
            return invalid_handle;
        handle = &it->second;
        return handle->access & (required | generic_read | generic_all | maximum_allowed) ? 0 : access_denied;
    };
    auto put = [&](const auto& value) {
        std::memcpy(output.data() + written, &value, sizeof(value));
        written += sizeof(value);
    };

    switch (method) {
    case 15: // ROpenSCManagerW
        if (!req.optional_name(u".", matches)) return st::INVALID_PARAMETER;
        if (!matches) error = 1722;
        [[fallthrough]];
    case 64:
        if (!req.optional_name(u"SERVICESACTIVE", matches) || !req.take(access) || !req.bytes.empty())
            return st::INVALID_PARAMETER;
        if (!matches && !error) error = 1065;
        access |= 1; // SC_MANAGER_CONNECT is implicit.
        break;
    case 16: { // ROpenServiceW
        std::u16string name;
        if (!req.take(key) || !req.name(name) || !req.take(access) || !req.bytes.empty()) return st::INVALID_PARAMETER;
        error = lookup(false, 1);
        if (!error) error = read_service(name, cfg);
        if (!error && upcase(cfg.name) == proxy_name) error = demand_proxy();
        break;
    }
    case 0: // RCloseServiceHandle
        if (!req.take(key) || !req.bytes.empty()) return st::INVALID_PARAMETER;
        if (output.size() < sizeof(ScmContext) + 4) return st::BUFFER_TOO_SMALL;
        if (key != context(key.id) || !contexts.erase(key.id)) error = invalid_handle;
        break;
    case 14: // REnumServicesStatusW
    case 42: // REnumServicesStatusExW
        if (!req.take(key)) return st::INVALID_PARAMETER;
        return enumerate(req, method == 42, lookup(false, 4), output, written);
    case 17: { // RQueryServiceConfigW
        u32 size;
        if (!req.take(key) || !req.take(size) || size > 8192 || !req.bytes.empty()) return st::INVALID_PARAMETER;
        error = lookup(true, 1);
        if (!error) error = read_service(handle->name, cfg);
        return query_config(cfg, size, error, output, written);
    }
    case 6: // RQueryServiceStatus
    case 40: { // RQueryServiceStatusEx
        if (!req.take(key)) return st::INVALID_PARAMETER;
        error = lookup(true, 4);
        Status status = error ? Status{} : service_status(handle->name, handle->type);
        if (method == 6) {
            if (!req.bytes.empty()) return st::INVALID_PARAMETER;
            if (output.size() < 32) return st::BUFFER_TOO_SMALL;
            for (unsigned i = 0; i < 7; ++i) put(status[i]);
        } else {
            u32 level, size;
            if (!req.take(level) || !req.take(size) || size > 8192 || !req.bytes.empty())
                return st::INVALID_PARAMETER;
            u32 padded = (size + 3) & ~3u;
            if (output.size() < padded + 12) return st::BUFFER_TOO_SMALL;
            if (!error && level) error = 124;
            if (!error && size < sizeof(status)) error = insufficient;
            put(size);
            if (!error) put(status);
            std::memset(output.data() + written, 0, padded + 4 - written);
            written = padded + 4;
            put(error == insufficient ? static_cast<u32>(sizeof(status)) : 0u);
        }
        put(error);
        return st::SUCCESS;
    }
    default:
        return st::NOT_SUPPORTED;
    }

    if (output.size() < sizeof(ScmContext) + 4) return st::BUFFER_TOO_SMALL;
    ScmContext result{};
    if (method != 0 && !error) {
        do { ++next_id; } while (!next_id || contexts.contains(next_id));
        contexts.emplace(next_id, Handle{std::move(cfg.name), access, cfg.type});
        result = context(next_id);
    }
    put(result);
    put(error);
    return st::SUCCESS;
}
} // namespace nt
