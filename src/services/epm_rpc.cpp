#include "epm_rpc.hpp"
#include <cstring>
#include "log.hpp"
#include "kernel_client.hpp"
#include "host.hpp"
#include "ipc.hpp"
#include <algorithm>

namespace nt {
namespace {
// TowerConstruct packs floors without NDR alignment. The final RHS is the
// NUL-terminated local port name, not the full object manager path.
constexpr u8 tower_prefix[] = {
    4, 0,
    19, 0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
    // NDR32 v2.0
    19, 0, 0x0d, 0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
    0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 2, 0, 0, 0,
    1, 0, 0x0c, 2, 0, 0, 0, // ncalrpc
    1, 0, 0x10,             // local endpoint
};
constexpr size_t aligned(size_t n) { return (n + 3) & ~size_t(3); }

u32 word(const u8* data) {
    u32 value;
    std::memcpy(&value, data, sizeof(value));
    return value;
}

bool local_tower(std::span<const u8> tower, lrpc::Interface& iface) {
    if (tower.size() < sizeof(tower_prefix) + 2 || std::memcmp(tower.data(), tower_prefix, 5) ||
        word(tower.data() + 21) >> 16 != 2 ||
        std::memcmp(tower.data() + 27, tower_prefix + 27, sizeof(tower_prefix) - 27)) return false;
    auto rhs = tower.subspan(sizeof(tower_prefix));
    if (rhs.size() != 2u + rhs[0] + 256u * rhs[1]) return false;
    std::memcpy(iface.data, tower.data() + 5, 16);
    iface.version = (word(tower.data() + 21) & 0xffff) | (word(tower.data() + 25) << 16);
    return true;
}

u32 service_slot(const lrpc::Interface& iface) {
    for (size_t i = 0; i < std::size(service_interfaces); ++i)
        if (iface == service_interfaces[i].interface) return i + 1;
    return 0;
}

struct LocalEntry {
    lrpc::Interface interface;
    std::string endpoint;
    u64 owner, port = 0;
    std::array<u8, 16> object{};
};

// Accessed only on the EPM host thread. Neither a reused listener name nor a
// recycled PID should revive a registration after its port has gone away.
std::vector<LocalEntry> entries;

u64 listener(const LocalEntry& entry, std::span<const u8> sid = {}, bool publish = false) {
    Ipc io;
    io.action = IpcAction::CheckListener;
    io.flags = OBJ_CASE_INSENSITIVE;
    if (entry.endpoint.front() != '\\') io.name = u"\\RPC Control\\";
    io.name.append(entry.endpoint.begin(), entry.endpoint.end());
    io.context = entry.owner;
    io.sid.assign(sid.begin(), sid.end());
    io.id = service_slot(entry.interface);
    if (publish) io.port = entry.port;
    int fd;
    if (!ok(client().ipc(io, fd)) || (!sid.empty() && !std::ranges::equal(io.sid, sid))) return 0;
    return io.port;
}

// ept_insert and ept_delete: conformant array of object UUID, tower
// pointer and varying annotation, followed by the deferred twr_t values.
u32 update(std::span<const Registration> reserved, u64 caller, bool insert, std::span<const u8> in) {
    constexpr u32 invalid = 1751; // EPT_S_INVALID_ENTRY
    if (in.size() < 8) return invalid;
    const auto initial = in.size();
    u32 count = word(in.data());
    if (!count || count > 64 || word(in.data() + 4) != count) return invalid;
    in = in.subspan(8);
    std::vector<LocalEntry> batch(count);
    for (u32 i = 0; i < count; ++i) {
        if (in.size() < 28 || !word(in.data() + 16) || word(in.data() + 20)) return invalid;
        std::memcpy(batch[i].object.data(), in.data(), 16);
        u32 n = word(in.data() + 24);
        if (n > 64 || in.size() < 28 + aligned(n) || (n && in[27 + n])) return invalid;
        in = in.subspan(28 + aligned(n));
    }
    for (u32 i = 0; i < count; ++i) {
        if (in.size() < 8) return invalid;
        u32 n = word(in.data());
        if (word(in.data() + 4) != n || in.size() < 8 + aligned(n)) return invalid;
        auto tower = in.subspan(8, n);
        in = in.subspan(8 + aligned(n));
        lrpc::Interface iface;
        if (!local_tower(tower, iface)) return invalid;
        auto name = tower.subspan(sizeof(tower_prefix) + 2);
        if (name.size() < 2 || name.size() > 255 || name.back()) return invalid;
        name = name.first(name.size() - 1);
        const bool absolute = name.front() == '\\';
        for (u8 ch : name) if (ch < 32 || ch > 126 || std::strchr(absolute ? "[]," : "[]\\,", ch)) return invalid;
        for (const auto& reg : reserved) if (iface == reg.interface) return 5;
        auto& entry = batch[i];
        entry.interface = iface;
        entry.endpoint.assign(name.begin(), name.end());
        entry.owner = caller;
        if (absolute && (!entry.endpoint.starts_with("\\Sessions\\") || entry.object == decltype(entry.object){}))
            return invalid;
        entry.port = listener(entry);
        if (!entry.port) return 5;
    }
    // Insert: three ULONGs and a hyper, aligned relative to the stub
    // (including the 20-byte context); delete: one ULONG.
    size_t tail = insert ? 20 + ((20 + initial - in.size()) & 4) : 4;
    if (in.size() != tail) return invalid;
    if (insert && entries.size() + count > 1024) {
        std::erase_if(entries, [](const auto& e) { return e.port != listener(e); });
        if (entries.size() + count > 1024) return 1723;
    }
    if (insert) for (const auto& entry : batch)
        if (listener(entry, {}, true) != entry.port) return 5;
    bool replace = insert && word(in.data());
    bool found = false;
    for (auto& item : batch) {
        found |= std::erase_if(entries, [&](const auto& e) {
            return e.owner == caller && e.interface == item.interface && e.object == item.object &&
                   (replace || e.port == item.port);
        }) != 0;
        LOG_TRACE("[epm] %s %08x v%u on %s", insert ? "insert" : "delete", item.interface.data[0],
                  item.interface.version, item.endpoint.c_str());
        if (insert) entries.push_back(std::move(item));
    }
    return insert || found ? 0 : 1753;
}

struct MapReply {
    u32 context[5];
    u32 count;
    u32 capacity, offset, actual;
};
} // namespace

// Local EPM v1.1 has a separate interface for registration. The first
// parameter is an in/out context; the listener, not the opaque context,
// establishes ownership and determines registration lifetime.
NTSTATUS epm_update(std::span<const Registration> registrations, u64 caller, u32 method,
                    std::span<const u8> input, std::span<u8> output, u32& written) {
    if (method != 2 && method != 3) return st::NOT_SUPPORTED;
    if (input.size() < 20) return st::INVALID_PARAMETER;
    if (output.size() < 24) return st::BUFFER_TOO_SMALL;
    const u32 context[5] = {0, u32(caller), u32(caller >> 32), 0x454d4150, 1};
    constexpr u32 nil[5]{};
    if (std::memcmp(input.data(), nil, 20) && std::memcmp(input.data(), context, 20)) return st::INVALID_HANDLE;
    u32 status = update(registrations, caller, method == 2, input.subspan(20));
    std::memcpy(output.data(), status ? input.data() : static_cast<const void*>(context), 20);
    std::memcpy(output.data() + 20, &status, 4);
    written = 24;
    return st::SUCCESS;
}

NTSTATUS epm_rpc(std::span<const Registration> registrations, u32 method,
                 std::span<const u8> input, std::span<u8> output, u32& written, std::optional<u32> service_pid, int& demand_fd) {
    written = 0;
    if (method != 3 && method != 7 && method != 8) return st::NOT_SUPPORTED;
    // Both SID-aware variants use reference pointers for object and
    // tower, followed by an optional conformant server SID.
    if (input.size() < 4) return st::INVALID_PARAMETER;
    const bool with_sid = method != 3;
    size_t object_size = with_sid || word(input.data()) ? 16 : 0;
    if (!with_sid) input = input.subspan(4);
    if (input.size() < object_size + 12 + 24) return st::INVALID_PARAMETER;
    constexpr u8 nil[20]{};
    std::array<u8, 16> object{};
    if (object_size) std::memcpy(object.data(), input.data(), object.size());
    const bool named = object != decltype(object){};
    input = input.subspan(object_size);
    if (!with_sid) {
        if (!word(input.data())) return st::INVALID_PARAMETER;
        input = input.subspan(4);
    }
    u32 length = word(input.data() + 4);
    LOG_TRACE("[epm] tower %u length %u remaining %zu", word(input.data()), length, input.size());
    if (word(input.data()) != length || input.size() < 8 + aligned(length) + 24) return st::INVALID_PARAMETER;
    auto tower = input.subspan(8, length);
    input = input.subspan(8 + aligned(length));
    std::span<const u8> server_sid;
    if (with_sid) {
        if (input.size() < 28) return st::INVALID_PARAMETER;
        bool sid = word(input.data());
        input = input.subspan(4);
        if (sid) {
            u32 count = word(input.data());
            if (count > 15 || input.size() < 12 + count * 4 + 24 || input[4] != 1 || input[5] != count)
                return st::INVALID_PARAMETER;
            server_sid = input.subspan(4, 8 + count * 4);
            input = input.subspan(12 + count * 4);
        }
    }
    if (input.size() != 24) return st::INVALID_PARAMETER;
    auto tail = input.last(24);
    u32 capacity = word(tail.data() + 20);
    if (!capacity) return st::INVALID_PARAMETER;
    lrpc::Interface iface;
    bool match = !std::memcmp(tail.data(), nil, sizeof(nil)) && local_tower(tower, iface);
    std::string endpoint;
    if (match) {
        // The server itself must be able to register while callers wait for
        // SERVICE_RUNNING. Keep the original map request on the EPM loop.
        const auto slot = service_slot(iface);
        if (!named && slot && !service_pid) {
            demand_fd = client().service_channel(slot);
            if (demand_fd >= 0) return st::PENDING;
        }
        auto fixed = slot ? service_interfaces[slot - 1].port : nullptr;
        if (!named && fixed && service_pid.value_or(0)) {
            // A fixed port need not be registered. Attest the actual
            // listener against the running generation before advertising it.
            std::u16string_view path(fixed);
            path.remove_prefix(std::u16string_view(u"\\RPC CONTROL\\").size());
            LocalEntry candidate{iface, std::string(path.begin(), path.end()), *service_pid};
            if (listener(candidate, server_sid)) endpoint = std::move(candidate.endpoint);
        } else if (!named && !slot) {
            auto mask = client().live_endpoints();
            for (size_t i = 0; i < registrations.size(); ++i) {
                if ((mask & (1u << i)) && registrations[i].interface == iface) {
                    endpoint = registrations[i].endpoint;
                    break;
                }
            }
        }
        if (!fixed && endpoint.empty()) {
            std::erase_if(entries, [&](const auto& e) { return e.interface == iface && listener(e) != e.port; });
            for (const auto& e : entries) {
                if (e.interface == iface && e.object == object && ((!slot && !service_pid) || service_pid == e.owner) &&
                    (server_sid.empty() || listener(e, server_sid) == e.port)) {
                    endpoint = e.endpoint;
                    break;
                }
            }
        }
        // TriggerInfo describes RPC interface arrival, not a listener. Ask
        // SCM only on a miss, then require this generation's registration.
        if (!named && !slot && endpoint.empty() && !service_pid) {
            demand_fd = client().service_channel(UINT32_MAX, iface.data);
            if (demand_fd >= 0) return st::PENDING;
        }
        match = !endpoint.empty();
    }
    u32 tower_size = sizeof(tower_prefix) + 2 + endpoint.size() + 1;
    LOG_TRACE("[epm] match %d capacity %u", match, capacity);

    // One registration exhausts the lookup, so the returned context is nil.
    MapReply reply{};
    reply.capacity = capacity;
    reply.count = reply.actual = match ? 1 : 0;
    size_t size = sizeof(reply) + (match ? 12 + aligned(tower_size) : 0) + 4;
    if (output.size() < size) return st::BUFFER_TOO_SMALL;
    auto* out = output.data();
    std::memcpy(out, &reply, sizeof(reply));
    out += sizeof(reply);
    if (match) {
        // Single full pointer, followed by the deferred tower's two counts.
        const u32 header[] = {1, tower_size, tower_size};
        std::memcpy(out, header, sizeof(header));
        out += sizeof(header);
        std::memcpy(out, tower.data(), sizeof(tower_prefix));
        out[sizeof(tower_prefix)] = endpoint.size() + 1;
        out[sizeof(tower_prefix) + 1] = 0;
        std::memcpy(out + sizeof(tower_prefix) + 2, endpoint.data(), endpoint.size() + 1);
        std::memset(out + tower_size, 0, aligned(tower_size) - tower_size);
        out += aligned(tower_size);
    }
    u32 status = match ? 0 : 1753; // EPT_S_NOT_REGISTERED
    std::memcpy(out, &status, sizeof(status));
    written = size;
    return st::SUCCESS;
}
} // namespace nt
