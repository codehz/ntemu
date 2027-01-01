#include "nsi.hpp"
#include "vm.hpp"
#include "fs.hpp"
#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <span>
#include <strings.h>
#include <algorithm>
#include <bit>
#include <cstring>
#include <linux/rtnetlink.h>
#include <ifaddrs.h>
#include <memory>
#include <net/if.h>
#include <netinet/in.h>
#include <netdb.h>
#include <netpacket/packet.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace nt {
namespace {
// NsiEnumerateObjectsAllParametersEx: four optional parallel arrays, in/out count.
struct Column {
    u64 data;
    u32 stride, reserved;
};
struct Query {
    u64 reserved[2], module, table;
    u32 store, flags;
    Column columns[4];
    u64 count;
};
static_assert(sizeof(Query) == 112);
constexpr u32 ndis = 0xeb004a11, ipv4 = 0xeb004a00, ipv6 = 0xeb004a01;

struct CountedName {
    u16 length;
    char16_t text[257];
};
struct InterfaceStatic {
    u32 index;
    CountedName description;
    u32 type, access, direction, connection;
    u32 guid[4];
    u32 reserved[4];
};
struct LinkConfig {
    u32 network_guid[4], admin;
    CountedName alias;
    u16 mac_length;
    u8 mac[32];
    u16 padding;
    CountedName name;
    u32 reserved;
};
struct LinkState {
    u32 status, flags, media, reserved, mtu;
    u64 counters[23];
    u32 compartment, tail;
};
struct LinkStatic {
    u32 index;
    CountedName description;
    u32 type, access, direction, connection, guid[4];
    u16 connector, mac_length;
    u8 mac[32];
    u32 flags, media, medium;
};
static_assert(sizeof(LinkConfig) == 0x444 && sizeof(LinkState) == 0xd8 && sizeof(LinkStatic) == 0x258);
struct InterfaceDynamic {
    u32 compartment, network_guid[4];
    CountedName alias;
    u32 status, flags, mtu;
    u16 mac_length;
    u8 mac[32];
    u8 reserved[0x290 - 0x246];
};
static_assert(sizeof(InterfaceStatic) == 0x238 && sizeof(InterfaceDynamic) == 0x290);

InterfaceStatic interface_static(const ifaddrs* link, const sockaddr_ll* packet, u32 type) {
    InterfaceStatic info{};
    info.index = packet->sll_ifindex;
    info.type = type;
    info.access = type == 24 ? 1 : 2;
    info.connection = 1;
    info.guid[0] = info.index;
    info.guid[1] = 0x454d4e54;
    info.guid[2] = 0x80;
    info.guid[3] = 0x01000000;
    auto name = widen(link->ifa_name);
    info.description.length = name.size() * 2;
    std::copy(name.begin(), name.end(), info.description.text);
    return info;
}

InterfaceDynamic interface_dynamic(const ifaddrs* link, const sockaddr_ll* packet, u32 type,
                                   int fd, const InterfaceStatic& info) {
    InterfaceDynamic state{};
    state.compartment = 1;
    std::copy_n(info.guid, 4, state.network_guid);
    state.alias = info.description;
    state.status = (link->ifa_flags & IFF_RUNNING) ? 1 : 2;
    if (type != 24) {
        state.mac_length = std::min<size_t>(packet->sll_halen, sizeof(packet->sll_addr));
        std::memcpy(state.mac, packet->sll_addr, state.mac_length);
    }
    ifreq req{};
    std::strncpy(req.ifr_name, link->ifa_name, IFNAMSIZ - 1);
    if (!ioctl(fd, SIOCGIFMTU, &req)) state.mtu = req.ifr_mtu;
    return state;
}

LinkConfig link_config(const ifaddrs* link, const InterfaceStatic& info,
                       const InterfaceDynamic& state) {
    LinkConfig config{};
    std::copy_n(info.guid, 4, config.network_guid);
    config.admin = link->ifa_flags & IFF_UP ? 1 : 2;
    config.alias = config.name = info.description;
    config.mac_length = state.mac_length;
    std::copy_n(state.mac, state.mac_length, config.mac);
    return config;
}

LinkState link_state(const InterfaceDynamic& state) {
    LinkState dynamic{};
    dynamic.compartment = state.compartment;
    dynamic.status = dynamic.media = state.status;
    dynamic.flags = state.status == 2 ? 2 : 0;
    dynamic.mtu = state.mtu;
    return dynamic;
}

LinkStatic link_static(const InterfaceStatic& info) {
    LinkStatic fixed{};
    fixed.index = info.index;
    fixed.description = info.description;
    fixed.type = info.type;
    fixed.access = info.access;
    fixed.connection = info.connection;
    fixed.media = info.type == 24 ? 17 : 0;
    std::copy_n(info.guid, 4, fixed.guid);
    return fixed;
}

struct AddressKey {
    u64 luid;
    u8 address[16];
};
struct AddressConfig {
    u32 preferred, valid, prefix_origin, suffix_origin, prefix, reserved[2];
};
struct AddressState {
    u32 scope, dad;
};

const void* ip_bytes(const sockaddr* addr) {
    if (addr->sa_family == AF_INET) return &reinterpret_cast<const sockaddr_in*>(addr)->sin_addr;
    return &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr;
}

// Match by name, not position: getifaddrs can return several addresses per link.
bool on_link(const ifaddrs* addr, const ifaddrs* link, int family) {
    return addr->ifa_addr && addr->ifa_addr->sa_family == family &&
           !std::strcmp(addr->ifa_name, link->ifa_name);
}

struct Enumeration {
    Query query;
    u64 total = 0;
    NTSTATUS status = st::SUCCESS;

    template<class T> void put(unsigned column, const T& value) {
        auto [base, stride, reserved] = query.columns[column];
        if (!stride || total >= query.count || !ok(status)) return;
        if (stride > sizeof(value)) {
            status = st::INVALID_PARAMETER;
            return;
        }
        u64 dest = base + total * stride;
        if (dest < base || !AddressSpace::get().writable(dest, stride)) {
            status = st::ACCESS_VIOLATION;
            return;
        }
        std::memcpy(reinterpret_cast<void*>(dest), &value, stride);
    }

    void interface(const ifaddrs* link, const sockaddr_ll* packet, u32 type, int fd) {
        auto info = interface_static(link, packet, type);
        auto state = interface_dynamic(link, packet, type, fd, info);
        if (query.table == 0) {
            put(1, link_config(link, info, state));
            put(2, link_state(state));
            put(3, link_static(info));
            return;
        }
        put(2, state);
        put(3, info);
    }

    void address(const ifaddrs* addr, u64 luid, int family) {
        AddressKey key{luid, {}};
        AddressConfig config{~0u, ~0u, 1, 1, 0, {}};
        AddressState state{0, 4}; // preferred
        unsigned length = family == AF_INET ? 4 : 16;
        std::memcpy(key.address, ip_bytes(addr->ifa_addr), length);
        if (addr->ifa_netmask) {
            auto mask = static_cast<const u8*>(ip_bytes(addr->ifa_netmask));
            for (unsigned i = 0; i < length; ++i) config.prefix += std::popcount(mask[i]);
        }
        if (family == AF_INET6)
            state.scope = reinterpret_cast<const sockaddr_in6*>(addr->ifa_addr)->sin6_scope_id;
        put(0, key);
        put(1, config);
        put(2, state);
        put(3, u64{});
    }
};

// Guest hosts aliases take precedence over the host NSS configuration.
u32 hosts_lookup(std::string name, std::span<sockaddr_in6> addresses) {
    ResolvedPath path;
    if (!ok(resolve_nt_path(u"\\??\\C:\\Windows\\System32\\drivers\\etc\\hosts", path)) || !path.exists) return 0;
    if (name.ends_with('.')) name.pop_back();
    std::ifstream file(path.host);
    std::string line, ip, alias;
    u32 count = 0;
    while (count < addresses.size() && std::getline(file, line)) {
        if (line.find('\0') != line.npos) continue;
        if (auto comment = line.find('#'); comment != line.npos) line.resize(comment);
        std::istringstream fields(std::move(line));
        if (!(fields >> ip)) continue;
        while (fields >> alias) {
            if (alias.ends_with('.')) alias.pop_back();
            if (strcasecmp(alias.c_str(), name.c_str())) continue;
            sockaddr_in v4{};
            v4.sin_family = AF_INET;
            auto& addr = addresses[count];
            if (inet_pton(AF_INET, ip.c_str(), &v4.sin_addr) == 1)
                std::memcpy(&addr, &v4, sizeof(v4));
            else if (inet_pton(AF_INET6, ip.c_str(), &addr.sin6_addr) == 1)
                addr.sin6_family = 23;
            else break;
            ++count;
            break;
        }
    }
    return count;
}

// Private METHOD_NEITHER request shared with components/dll/netns.c. Resolve on the
// calling thread, never in the shared kernel server or io_uring consumer.
NTSTATUS resolve_name(u64 input, u32 length) {
    struct Lookup {
        char16_t name[256];
        u32 count;
        sockaddr_in6 addresses[32];
    };
    if (length != sizeof(Lookup)) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.readable(input, length) || !vm.writable(input, length)) return st::ACCESS_VIOLATION;
    Lookup lookup{};
    std::memcpy(lookup.name, reinterpret_cast<void*>(input), sizeof(lookup.name));
    if (lookup.name[255] || !lookup.name[0]) return st::INVALID_PARAMETER;
    auto name = narrow(lookup.name);
    lookup.count = hosts_lookup(name, lookup.addresses);
    if (lookup.count) {
        std::memcpy(reinterpret_cast<void*>(input), &lookup, sizeof(lookup));
        return st::SUCCESS;
    }
    addrinfo hints{}, *list = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(name.c_str(), nullptr, &hints, &list)) return st::NOT_FOUND;
    for (auto* it = list; it && lookup.count < 32; it = it->ai_next) {
        if (it->ai_family != AF_INET && it->ai_family != AF_INET6) continue;
        if (it->ai_addrlen > sizeof(sockaddr_in6)) continue;
        auto& addr = lookup.addresses[lookup.count++];
        std::memcpy(&addr, it->ai_addr, it->ai_addrlen);
        if (it->ai_family == AF_INET6) addr.sin6_family = 23;
    }
    freeaddrinfo(list);
    std::memcpy(reinterpret_cast<void*>(input), &lookup, sizeof(lookup));
    return st::SUCCESS;
}

u32 link_type(const ifaddrs* link) {
    return link->ifa_flags & IFF_LOOPBACK ? 24 : 6;
}

// NSI IP table 16. Addresses stay in network order throughout.
template<size_t N> struct ForwardKey {
    u32 compartment;
    u8 prefix[N], bits, reserved[15];
    u64 luid, next_luid;
    u8 gateway[N];
};
struct ForwardConfig {
    u32 site, valid, preferred, metric, protocol;
    u8 loopback, automatic, publish, immortal;
    u32 reserved;
};
template<size_t N> struct ForwardState {
    u32 age;
    u8 address[N];
};
struct ForwardInfo {
    u32 origin, index;
};
static_assert(sizeof(ForwardKey<4>) == 48 && sizeof(ForwardKey<16>) == 72);

template<size_t N> struct Route {
    ForwardKey<N> key;
    ForwardConfig config;
    ForwardState<N> state;
    ForwardInfo info;
    u32 scope;
    u8 source[N];
};
static_assert(sizeof(Route<4>) == 104 && sizeof(Route<16>) == 152);

// NSI table 0 takes a destination/source pair plus optional interface LUID.
template<size_t N> struct BestKey {
    u32 compartment;
    u8 destination[N];
    u32 zone;
    u8 source[N];
    u32 source_zone;
    u64 luid;
};
static_assert(sizeof(BestKey<4>) == 32 && sizeof(BestKey<16>) == 56);

template<size_t N> struct Selection {
    BestKey<N> input;
    Route<N> best;

    void consider(Route<N>& row, const ifaddrs* links, const ifaddrs* link) {
        auto& key = row.key;
        if ((input.luid && input.luid != key.luid) ||
            (input.zone && (input.zone & 0x0fffffff) != row.info.index) ||
            (input.source_zone && (input.source_zone & 0x0fffffff) != row.info.index)) return;
        unsigned bytes = key.bits / 8, tail = key.bits % 8;
        if (std::memcmp(key.prefix, input.destination, bytes) ||
            (tail && ((key.prefix[bytes] ^ input.destination[bytes]) >> (8 - tail)))) return;
        if (best.info.index && (best.key.bits > key.bits ||
            (best.key.bits == key.bits && best.config.metric <= row.config.metric))) return;
        u8 zero[N]{};
        bool specified = std::memcmp(input.source, zero, N);
        int score = -1;
        for (auto addr = links; addr; addr = addr->ifa_next) {
            if (!on_link(addr, link, N == 4 ? AF_INET : AF_INET6)) continue;
            auto ip = static_cast<const u8*>(ip_bytes(addr->ifa_addr));
            if (specified && std::memcmp(input.source, ip, N)) continue;
            int rank = !std::memcmp(row.source, ip, N) ? 256 : 0;
            for (size_t i = 0; i < N; ++i) {
                u8 diff = ip[i] ^ input.destination[i];
                rank += std::countl_zero(diff);
                if (diff) break;
            }
            if (rank <= score) continue;
            score = rank;
            best = row;
            std::memcpy(best.source, ip, N);
            if constexpr (N == 16)
                best.scope = reinterpret_cast<const sockaddr_in6*>(addr->ifa_addr)->sin6_scope_id;
        }
    }
};

template<size_t N> void emit_route(Enumeration& rows, const ifaddrs* links, const rtmsg* msg,
                                   int length, Selection<N>* selection) {
    if (msg->rtm_dst_len > N * 8 || msg->rtm_src_len ||
        (msg->rtm_type != RTN_UNICAST && msg->rtm_type != RTN_LOCAL && msg->rtm_type != RTN_BROADCAST)) return;
    Route<N> row{};
    auto& key = row.key;
    key.compartment = 1;
    key.bits = msg->rtm_dst_len;
    auto& config = row.config;
    config.valid = config.preferred = ~0u;
    config.immortal = 1;
    config.loopback = msg->rtm_type == RTN_LOCAL;
    config.protocol = msg->rtm_protocol == RTPROT_KERNEL ? 2 : 3; // local or net management
    if (msg->rtm_protocol == RTPROT_DHCP) {
        config.protocol = 19;
        row.info.origin = 2;
    } else if (msg->rtm_protocol == RTPROT_RA) {
        config.protocol = 4;
        config.automatic = 1;
        row.info.origin = 4;
    }
    for (auto attr = RTM_RTA(msg); RTA_OK(attr, length); attr = RTA_NEXT(attr, length)) {
        auto copy = [&](auto& value) {
            if (RTA_PAYLOAD(attr) == sizeof(value)) std::memcpy(&value, RTA_DATA(attr), sizeof(value));
        };
        switch (attr->rta_type) {
        case RTA_DST: copy(key.prefix); break;
        case RTA_GATEWAY: copy(key.gateway); break;
        case RTA_OIF: copy(row.info.index); break;
        case RTA_PRIORITY: copy(config.metric); break;
        case RTA_PREFSRC: copy(row.source); break;
        }
    }
    for (auto link = links; link; link = link->ifa_next) {
        if (!link->ifa_addr || link->ifa_addr->sa_family != AF_PACKET) continue;
        auto packet = reinterpret_cast<const sockaddr_ll*>(link->ifa_addr);
        if (u32(packet->sll_ifindex) != row.info.index) continue;
        key.luid = key.next_luid = nsi_link_luid(row.info.index, link_type(link));
        std::memcpy(row.state.address, key.prefix, N);
        if (selection) return selection->consider(row, links, link);
        rows.put(0, key);
        struct { ForwardConfig config; u32 reserved; } rw{config, 0};
        rows.put(1, rw);
        struct { u32 age, reserved[3]; u8 address[N]; } dynamic{};
        std::memcpy(dynamic.address, key.prefix, N);
        rows.put(2, dynamic);
        rows.put(3, row.info);
        ++rows.total;
        return;
    }
}

// Include the local table (in particular host routes to loopback addresses).
template<size_t N> NTSTATUS dump_routes(Enumeration& rows, const ifaddrs* links, int family,
                                       int fd, Selection<N>* selection = nullptr) {
    struct {
        nlmsghdr header;
        rtmsg route;
    } request{};
    request.header = {sizeof(request), RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 1, 0};
    request.route.rtm_family = family;
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (sendto(fd, &request, sizeof(request), 0, reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0)
        return st::UNSUCCESSFUL;
    alignas(nlmsghdr) char buffer[32768];
    for (;;) {
        sockaddr_nl sender{};
        socklen_t size = sizeof(sender);
        int left = recvfrom(fd, buffer, sizeof(buffer), MSG_TRUNC, reinterpret_cast<sockaddr*>(&sender), &size);
        if (left < 0 && errno == EINTR) continue;
        if (left <= 0 || size_t(left) > sizeof(buffer) || sender.nl_pid) return st::UNSUCCESSFUL;
        for (auto h = reinterpret_cast<nlmsghdr*>(buffer); NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) return st::UNSUCCESSFUL;
            if (h->nlmsg_type == NLMSG_DONE) {
                int result = 0;
                if (h->nlmsg_len >= NLMSG_LENGTH(sizeof(result))) std::memcpy(&result, NLMSG_DATA(h), 4);
                return result ? st::UNSUCCESSFUL : rows.status;
            }
            if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg)))
                return st::UNSUCCESSFUL;
            auto msg = static_cast<rtmsg*>(NLMSG_DATA(h));
            if (msg->rtm_family != family) continue;
            emit_route<N>(rows, links, msg, RTM_PAYLOAD(h), selection);
            if (!ok(rows.status)) return rows.status;
        }
    }
}

template<size_t N> NTSTATUS select_route(Enumeration& rows, u64 key, u32 size, Selection<N>& selection) {
    constexpr int family = N == 4 ? AF_INET : AF_INET6;
    if (size != sizeof(selection.input)) return st::INVALID_PARAMETER;
    if (!AddressSpace::get().readable(key, size)) return st::ACCESS_VIOLATION;
    std::memcpy(&selection.input, reinterpret_cast<void*>(key), size);
    ifaddrs* list;
    if (getifaddrs(&list)) return st::UNSUCCESSFUL;
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> snapshot(list, freeifaddrs);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return st::UNSUCCESSFUL;
    auto status = dump_routes(rows, list, family, fd, &selection);
    close(fd);
    if (!ok(status)) return status;
    if (!selection.best.info.index) return st::NOT_FOUND;
    return st::SUCCESS;
}

template<size_t N> NTSTATUS best_route(Enumeration& rows) {
    Selection<N> selection{};
    auto& cols = rows.query.columns;
    if (cols[1].stride || cols[2].stride != sizeof(selection.best) || cols[3].stride) return st::INVALID_PARAMETER;
    auto status = select_route(rows, cols[0].data, cols[0].stride, selection);
    if (!ok(status)) return status;
    rows.query.count = 1;
    rows.put(2, selection.best);
    return rows.status;
}

NTSTATUS get_parameter(u64 input, u32 length) {
    struct Parameter {
        u64 reserved[2], module, table, store, key;
        u32 key_size, padding;
        u32 kind, reserved2;
        u64 data;
        u32 size, offset;
    } p;
    static_assert(sizeof(Parameter) == 80 && offsetof(Parameter, offset) == 76);
    auto& vm = AddressSpace::get();
    if (length != sizeof(p)) return st::INVALID_PARAMETER;
    if (!vm.readable(input, length)) return st::ACCESS_VIOLATION;
    std::memcpy(&p, reinterpret_cast<void*>(input), length);
    if (!vm.readable(p.module, 24)) return st::ACCESS_VIOLATION;
    u32 module;
    std::memcpy(&module, reinterpret_cast<void*>(p.module + 8), 4);
    auto read_field = [&](const auto& row) -> NTSTATUS {
        if (!p.size || u64(p.offset) + p.size > sizeof(row)) return st::INVALID_PARAMETER;
        if (!vm.writable(p.data, p.size)) return st::ACCESS_VIOLATION;
        std::memcpy(reinterpret_cast<void*>(p.data), reinterpret_cast<const u8*>(&row) + p.offset, p.size);
        return st::SUCCESS;
    };
    // GetBestInterfaceEx requests the index field of the same dynamic
    // route row returned in full by GetBestRoute2.
    if ((module == ipv4 || module == ipv6) && !p.table && p.kind == 1) {
        auto route_field = [&]<size_t N>() {
            Enumeration rows{};
            Selection<N> selection{};
            auto status = select_route(rows, p.key, p.key_size, selection);
            return ok(status) ? read_field(selection.best) : status;
        };
        return module == ipv4 ? route_field.operator()<4>() : route_field.operator()<16>();
    }
    if (module != ndis) return st::NOT_FOUND;
    // A single network namespace. IP Helper obtains the current compartment
    // from table 8, then maps compartment -> namespace -> default compartment.
    constexpr u32 compartment = 1;
    constexpr u32 network[4] = {};
    if (p.table == 8 && !p.kind && !p.key_size) return read_field(compartment);
    if (p.table == 7 && !p.kind && p.key_size == sizeof(compartment) && p.offset == 0x654) {
        if (!vm.readable(p.key, p.key_size)) return st::ACCESS_VIOLATION;
        if (std::memcmp(reinterpret_cast<void*>(p.key), &compartment, p.key_size)) return st::NOT_FOUND;
        p.offset = 0;
        return read_field(network);
    }
    if (p.table == 11 && p.kind == 2 && p.key_size == sizeof(network)) {
        if (!vm.readable(p.key, p.key_size)) return st::ACCESS_VIOLATION;
        if (std::memcmp(reinterpret_cast<void*>(p.key), network, p.key_size)) return st::NOT_FOUND;
        return read_field(compartment);
    }
    if (p.table > 2 || p.kind > 2) return st::NOT_FOUND;
    bool by_luid = p.table != 2;
    if (p.key_size != (by_luid ? 8 : 4) || !p.size) return st::INVALID_PARAMETER;
    if (!vm.readable(p.key, p.key_size) || !vm.writable(p.data, p.size))
        return st::ACCESS_VIOLATION;
    u64 key = 0;
    std::memcpy(&key, reinterpret_cast<void*>(p.key), p.key_size);
    ifaddrs* list;
    if (getifaddrs(&list)) return st::UNSUCCESSFUL;
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> snapshot(list, freeifaddrs);
    for (auto link = list; link; link = link->ifa_next) {
        if (!link->ifa_addr || link->ifa_addr->sa_family != AF_PACKET) continue;
        u32 index = reinterpret_cast<const sockaddr_ll*>(link->ifa_addr)->sll_ifindex;
        u32 type = link_type(link);
        u64 luid = nsi_link_luid(index, type);
        if (key != (by_luid ? luid : index)) continue;
        if (p.table == 2) return p.kind == 2 ? read_field(luid) : st::NOT_FOUND;
        auto packet = reinterpret_cast<const sockaddr_ll*>(link->ifa_addr);
        auto info = interface_static(link, packet, type);
        if (p.kind == 2) return p.table ? read_field(info) : read_field(link_static(info));
        if (!p.kind && p.table) return st::NOT_FOUND;
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return st::UNSUCCESSFUL;
        auto state = interface_dynamic(link, packet, type, fd, info);
        close(fd);
        if (!p.kind) return read_field(link_config(link, info, state));
        return p.table ? read_field(state) : read_field(link_state(state));
    }
    return st::NOT_FOUND;
}
} // namespace

NTSTATUS nsi_ioctl(u32 code, u64 input, u32 length) {
    if (code == 0x122003) return resolve_name(input, length);
    if (code == 0x120007) return get_parameter(input, length);
    // GetAllParameters omits the enumeration count and supplies the key as input.
    bool single = code == 0x12000f;
    if (!single && code != 0x12001b) return st::INVALID_DEVICE_REQUEST;
    if (length != (single ? offsetof(Query, count) : sizeof(Query))) return st::INVALID_PARAMETER;
    auto& as = AddressSpace::get();
    if (!as.readable(input, length) || (!single && !as.writable(input + offsetof(Query, count), 8)))
        return st::ACCESS_VIOLATION;
    Enumeration rows{};
    auto& q = rows.query;
    std::memcpy(&q, reinterpret_cast<void*>(input), length);
    if (!as.readable(q.module, 24)) return st::ACCESS_VIOLATION;
    u32 module;
    std::memcpy(&module, reinterpret_cast<void*>(q.module + 8), 4);
    bool ip = module == ipv4 || module == ipv6;
    bool interfaces = module == ndis && q.table <= 1;
    // The network compilation context (NDIS table 8) is not an enumerate row:
    // a single-key query for it returns the current compartment.
    bool context = module == ndis && q.table == 8;
    u64 key = 0;
    if (single) {
        if (ip && !q.table)
            return module == ipv4 ? best_route<4>(rows) : best_route<16>(rows);
        if (!interfaces && !context) return st::NOT_FOUND;
        // The key column index varies: interface rows index column 0 while the
        // compilation context arrives in column 1 with an exit size in column 0.
        unsigned key_column = q.columns[0].stride == sizeof(key) ? 0 : q.columns[1].stride == sizeof(key) ? 1 : 4;
        if (key_column == 4) return st::INVALID_PARAMETER;
        if (!as.readable(q.columns[key_column].data, sizeof(key))) return st::ACCESS_VIOLATION;
        std::memcpy(&key, reinterpret_cast<void*>(q.columns[key_column].data), sizeof(key));
        q.count = 1;
        if (context) {
            // NDIS table 8 answers the network compilation context as one row:
            // identity in the key column, scope in the value column.
            struct NetworkContext {
                u64 identity[2];
            } answer{{1, 1}};
            rows.put(key_column == 0 ? 0 : 1, answer.identity[0]);
            rows.put(key_column == 0 ? 1 : 0, answer.identity[1]);
            rows.total = 1;
            return st::SUCCESS;
        }
    }
    bool addresses = ip && q.table == 10;
    bool ip_interfaces = ip && q.table == 7;
    // getifaddrs has no anycast or multicast membership rows.
    bool empty = ip && (q.table == 8 || q.table == 9);
    bool routes = ip && q.table == 16;
    if (!interfaces && !addresses && !ip_interfaces && !empty && !routes) return st::NOT_FOUND;
    bool count_only = true;
    for (auto col : q.columns) if (col.stride) count_only = false;
    if (count_only) q.count = 0;
    if (!empty) {
        ifaddrs* list;
        if (getifaddrs(&list)) return st::UNSUCCESSFUL;
        std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> snapshot(list, freeifaddrs);
        int family = module == ipv4 ? AF_INET : AF_INET6;
        if (routes) {
            int netlink = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
            if (netlink < 0) return st::UNSUCCESSFUL;
            rows.status = family == AF_INET ? dump_routes<4>(rows, list, family, netlink)
                                            : dump_routes<16>(rows, list, family, netlink);
            close(netlink);
            list = nullptr;
        }
        int fd = interfaces && q.count ? socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
        for (auto link = list; link && ok(rows.status); link = link->ifa_next) {
            if (!link->ifa_addr || link->ifa_addr->sa_family != AF_PACKET) continue;
            auto packet = reinterpret_cast<const sockaddr_ll*>(link->ifa_addr);
            u32 type = link_type(link);
            u64 luid = nsi_link_luid(packet->sll_ifindex, type);
            if (interfaces) {
                if (single && key != luid) continue;
                if (rows.total < q.count) {
                    if (!single) rows.put(0, luid);
                    rows.interface(link, packet, type, fd);
                }
                ++rows.total;
                if (single) break;
                continue;
            }
            for (auto addr = list; addr; addr = addr->ifa_next) {
                if (!on_link(addr, link, family)) continue;
                if (ip_interfaces) {
                    u32 config[60]{}, state[64]{}, info[8]{};
                    rows.put(0, luid);
                    rows.put(1, config);
                    rows.put(2, state);
                    rows.put(3, info);
                    ++rows.total;
                    break;
                }
                if (rows.total < q.count) rows.address(addr, luid, family);
                ++rows.total;
            }
        }
        if (fd >= 0) close(fd);
    }
    if (!ok(rows.status)) return rows.status;
    if (single) return rows.total ? st::SUCCESS : st::NOT_FOUND;
    u64 count = count_only ? rows.total : std::min(rows.total, q.count);
    std::memcpy(reinterpret_cast<void*>(input + offsetof(Query, count)), &count, sizeof(count));
    return count < rows.total ? st::BUFFER_OVERFLOW : st::SUCCESS;
}
} // namespace nt
