#include "dns_rpc.hpp"
#include "resolver.hpp"
#include "log.hpp"
#include <algorithm>
#include <cstring>

namespace nt {
namespace {
// DNS_ADDR and DNS_ADDR_ARRAY have no pointers and are identical on the
// NDR32 wire and in memory. The conformant count precedes the array header.
struct DnsAddress {
    u16 family, port;
    u8 data[28];
    u32 length, reserved[7];
};
struct AddressList {
    u32 conformant, capacity, count, tag;
    u16 family, reserved;
    u32 flags[4];
    DnsAddress addresses[3];
};
static_assert(sizeof(DnsAddress) == 64 && offsetof(AddressList, addresses) == 36);

AddressList server_list(u16 family) {
    AddressList list{};
    for (const auto& server : name_servers()) {
        u16 af = server.family == AF_INET ? 2 : 23;
        if (family && family != af) continue;
        auto& address = list.addresses[list.count++];
        address.family = af;
        address.port = htons(53);
        address.length = af == 2 ? 16 : 28;
        std::memcpy(address.data + (af == 2 ? 0 : 4), &server.address, af == 2 ? 4 : 16);
    }
    list.conformant = list.capacity = list.count;
    list.family = family;
    return list;
}

NTSTATUS adapters(std::span<const u8> input, std::span<u8> output, u32& written) {
    // [in] family, flags, adapter count, conformant array of interface keys.
    struct Request { u16 family, pad[3]; u64 flags; u32 count, conformant; };
    Request req;
    if (input.size() < sizeof(req)) return st::INVALID_PARAMETER;
    std::memcpy(&req, input.data(), sizeof(req));
    // Each key has 92 wire bytes. NDR aligns successive LUIDs to eight
    // bytes, but the final key has no trailing padding.
    if (!req.count || req.count != req.conformant || (req.family && req.family != 2 && req.family != 23) ||
        input.size() - sizeof(req) != req.count * 96ull - 4) return st::INVALID_PARAMETER;
    AddressList servers{};
    if (!(req.flags & 8)) servers = server_list(req.family);
    // Each adapter has two optional suffixes, a DNS address list and two
    // registration flags. No suffix or dynamic registration is configured.
    struct Adapter { u32 suffix, search, servers, registration, suffix_registration; };
    size_t bytes = servers.count ? offsetof(AddressList, addresses) + servers.count * sizeof(DnsAddress) : 0;
    size_t size = 12 + req.count * (sizeof(Adapter) + bytes);
    if (size > output.size()) return st::BUFFER_TOO_SMALL;
    u32 prefix[] = {0x20000, req.count};
    std::memcpy(output.data(), prefix, sizeof(prefix));
    auto* row = output.data() + sizeof(prefix);
    auto* deferred = row + req.count * sizeof(Adapter);
    for (u32 i = 0; i < req.count; ++i) {
        Adapter adapter{};
        if (bytes) {
            adapter.servers = 0x20004 + i * 4;
            std::memcpy(deferred, &servers, bytes);
            deferred += bytes;
        }
        std::memcpy(row, &adapter, sizeof(adapter));
        row += sizeof(adapter);
    }
    std::memset(deferred, 0, 4); // ERROR_SUCCESS
    written = size;
    return st::SUCCESS;
}
} // namespace

NTSTATUS dns_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
    LOG_TRACE("[dns] method %u, input %zu", method, input.size());
    if (method == 23) return adapters(input, output, written);
    return st::NOT_SUPPORTED;
}
} // namespace nt
