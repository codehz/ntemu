#include "epm_rpc.hpp"
#include <cstring>
#include "log.hpp"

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

struct MapReply {
    u32 context[5];
    u32 count;
    u32 capacity, offset, actual;
};
} // namespace

NTSTATUS epm_rpc(std::span<const Registration> registrations, u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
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
    bool match = !std::memcmp(input.data(), nil, object_size);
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
    if (with_sid) {
        if (input.size() < 28) return st::INVALID_PARAMETER;
        bool sid = word(input.data());
        input = input.subspan(4);
        if (sid) {
            u32 count = word(input.data());
            if (count > 15 || input.size() < 12 + count * 4 + 24 || input[4] != 1 || input[5] != count)
                return st::INVALID_PARAMETER;
            input = input.subspan(12 + count * 4);
        }
    }
    if (input.size() != 24) return st::INVALID_PARAMETER;
    auto tail = input.last(24);
    u32 capacity = word(tail.data() + 20);
    if (!capacity) return st::INVALID_PARAMETER;
    match = match && !std::memcmp(tail.data(), nil, sizeof(nil)) &&
            length >= sizeof(tower_prefix) + 2 &&
            !std::memcmp(tower.data(), tower_prefix, 5) && word(tower.data() + 21) >> 16 == 2 &&
            !std::memcmp(tower.data() + 27, tower_prefix + 27, sizeof(tower_prefix) - 27);
    std::string_view endpoint;
    if (match) {
        u32 version = (word(tower.data() + 21) & 0xffff) | (word(tower.data() + 25) << 16);
        for (const auto& reg : registrations) {
            if (reg.interface.version == version && !std::memcmp(reg.interface.data, tower.data() + 5, 16)) {
                endpoint = reg.endpoint;
                break;
            }
        }
        match = !endpoint.empty();
    }
    u32 tower_size = sizeof(tower_prefix) + 2 + endpoint.size() + 1;
    LOG_TRACE("[epm] match %d capacity %u", match, capacity);
    if (match) {
        auto rhs = tower.subspan(sizeof(tower_prefix));
        if (rhs.size() != 2u + rhs[0] + 256u * rhs[1]) return st::INVALID_PARAMETER;
    }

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
