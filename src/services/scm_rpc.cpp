#include "scm_rpc.hpp"
#include "syscall.hpp"
#include <cstring>
#include <mutex>
#include <sys/random.h>
#include <string_view>
#include <unordered_map>

namespace nt {
namespace {
// MS-SCMR, ncalrpc:[ntsvcs]. NDR context handles are attributes + UUID.
struct ScmContext {
    u32 attributes, id, tag, reserved[2];
    bool operator==(const ScmContext&) const = default;
};
static_assert(sizeof(ScmContext) == 20);
constexpr u32 invalid_handle = 6, access_denied = 5, no_service = 1060;
constexpr u32 generic_read = 0x80000000, generic_all = 0x10000000, maximum_allowed = 0x02000000;

struct Request {
    std::span<const u8> bytes;

    template<typename T> bool take(T& value) {
        if (bytes.size() < sizeof(T)) return false;
        std::memcpy(&value, bytes.data(), sizeof(T));
        bytes = bytes.subspan(sizeof(T));
        return true;
    }

    // Conformant varying UTF-16 string, followed by a DWORD-aligned argument.
    bool name(std::u16string_view expected, bool& matches) {
        u32 maximum, offset, count;
        if (!take(maximum) || !take(offset) || !take(count) || offset || !count ||
            count > maximum || maximum > 257) return false;
        matches = count == expected.size() + 1;
        for (u32 i = 0; i < count; ++i) {
            u16 ch;
            if (!take(ch) || (ch == 0) != (i + 1 == count)) return false;
            if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
            if (matches && ch && ch != expected[i]) matches = false;
        }
        u16 padding;
        return !(count & 1) || take(padding);
    }

    bool optional_name(std::u16string_view expected, bool& matches) {
        u32 pointer;
        matches = true;
        return take(pointer) && (!pointer || name(expected, matches));
    }
};


} // namespace

NTSTATUS scm_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
    static ScmState local(process().pid);
    static std::mutex lock;
    std::lock_guard guard(lock);
    return local.invoke(method, input, output, written);
}

ScmState::ScmState(u64 host) : pid(host) {
    if (::getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce)) std::abort();
}

NTSTATUS ScmState::invoke(u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
    auto context = [&](u32 id) { return ScmContext{0, id, 0x53434d, {u32(nonce), u32(nonce >> 32)}}; };
    written = 0;
    Request req{input};
    ScmContext key{};
    u32 access = 0, error = 0;
    bool matches = false;
    auto lookup = [&](bool service) -> u32 {
        auto it = contexts.find(key.id);
        if (key != context(key.id) || it == contexts.end() || it->second.service != service)
            return invalid_handle;
        // SC_MANAGER_CONNECT / SERVICE_QUERY_STATUS.
        u32 allowed = service ? (4 | generic_read) : 1;
        return it->second.access & (allowed | generic_all | maximum_allowed) ? 0 : access_denied;
    };
    auto put = [&](const auto& value) {
        std::memcpy(output.data() + written, &value, sizeof(value));
        written += sizeof(value);
    };

    switch (method) {
    case 15: // ROpenSCManagerW (optional machine and database)
        if (!req.optional_name(u".", matches)) return st::INVALID_PARAMETER;
        if (!matches) error = 1722; // RPC_S_SERVER_UNAVAILABLE
        [[fallthrough]];
    case 64: // Local explicit binding: only the database is transmitted.
        if (!req.optional_name(u"servicesactive", matches) || !req.take(access) || !req.bytes.empty())
            return st::INVALID_PARAMETER;
        if (!matches && !error) error = 1065; // ERROR_DATABASE_DOES_NOT_EXIST
        access |= 1; // SC_MANAGER_CONNECT is implicit.
        break;
    case 16: // ROpenServiceW
        if (!req.take(key) || !req.name(u"winhttpautoproxysvc", matches) ||
            !req.take(access) || !req.bytes.empty()) return st::INVALID_PARAMETER;
        error = lookup(false);
        if (!error && !matches) error = no_service;
        break;
    case 0: // RCloseServiceHandle
        if (!req.take(key) || !req.bytes.empty()) return st::INVALID_PARAMETER;
        if (output.size() < sizeof(ScmContext) + 4) return st::BUFFER_TOO_SMALL;
        if (key != context(key.id) || !contexts.erase(key.id)) error = invalid_handle;
        break;
    case 6: // RQueryServiceStatus
    case 40: { // RQueryServiceStatusEx
        if (!req.take(key)) return st::INVALID_PARAMETER;
        error = lookup(true);
        // SERVICE_WIN32_SHARE_PROCESS, SERVICE_RUNNING, no accepted controls.
        u32 status[] = {0x20, 4, 0, 0, 0, 0, 0, static_cast<u32>(pid), 0};
        if (method == 6) {
            if (!req.bytes.empty()) return st::INVALID_PARAMETER;
            if (output.size() < 32) return st::BUFFER_TOO_SMALL;
            for (unsigned i = 0; i < 7; ++i) put(error ? 0u : status[i]);
        } else {
            u32 level, size;
            if (!req.take(level) || !req.take(size) || size > 8192 || !req.bytes.empty())
                return st::INVALID_PARAMETER;
            u32 padded = (size + 3) & ~3u;
            if (output.size() < padded + 12) return st::BUFFER_TOO_SMALL;
            if (!error && level) error = 124; // ERROR_INVALID_LEVEL
            if (!error && size < sizeof(status)) error = 122; // ERROR_INSUFFICIENT_BUFFER
            put(size); // [out, size_is(cbBufSize)] BYTE array
            if (!error) put(status);
            std::memset(output.data() + written, 0, padded + 4 - written);
            written = padded + 4;
            put(error == 122 ? static_cast<u32>(sizeof(status)) : 0u);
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
        contexts.emplace(next_id, Handle{method == 16, access});
        result = context(next_id);
    }
    put(result);
    put(error);
    return st::SUCCESS;
}
} // namespace nt
