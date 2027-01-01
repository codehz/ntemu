#include "nsi_changes.hpp"
#include "nsi.hpp"
#include "kernel_client.hpp"
#include "server_internal.hpp"
#include "vm.hpp"
#include <ifaddrs.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netpacket/packet.h>

namespace nt {
struct NsiSubscriptions {
    struct Watch {
        NsiTable table;
        int fd = -1;
        ~Watch() { if (fd >= 0) ::close(fd); }
    };
    std::map<u64, Watch> registrations;
    u64 next = 0;
};

NTSTATUS nsi_subscription(File& file, u32 code, u64 input, u32 length) {
    // Nsi[De]RegisterChangeNotificationEx, Win11 x64. Only the opaque
    // cookie crosses back into the caller; no guest pointers are retained.
    struct Request {
        u64 reserved, module;
        u32 table, padding;
        u64 cookie, flags, context, scope, client, result;
    } request{};
    static_assert(sizeof(Request) == 72 && offsetof(Request, context) == 40);
    const bool add = code == 0x12001f;
    if (length != (add ? sizeof(Request) : offsetof(Request, context))) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.readable(input, length)) return st::ACCESS_VIOLATION;
    std::memcpy(&request, reinterpret_cast<void*>(input), length);
    NsiTable table{{}, request.table};
    if (!vm.readable(request.module, sizeof(table.module))) return st::ACCESS_VIOLATION;
    std::memcpy(table.module.data(), reinterpret_cast<void*>(request.module), sizeof(table.module));
    std::lock_guard guard(file.mu);
    if (!add) {
        if (!file.nsi_subscriptions) return st::NOT_FOUND;
        auto& watches = file.nsi_subscriptions->registrations;
        auto it = watches.find(request.cookie);
        if (it == watches.end() || it->second.table != table) return st::NOT_FOUND;
        watches.erase(it);
        return st::SUCCESS;
    }
    if (request.cookie) return st::INVALID_PARAMETER;
    if (!vm.writable(request.result, sizeof(u64))) return st::ACCESS_VIOLATION;
    int fd;
    auto status = client().nsi_watch(table, fd);
    if (!ok(status)) return status;
    if (!file.nsi_subscriptions) file.nsi_subscriptions = std::make_shared<NsiSubscriptions>();
    auto& state = *file.nsi_subscriptions;
    do { ++state.next; } while (!state.next || state.registrations.contains(state.next));
    auto& watch = state.registrations[state.next];
    watch.table = table;
    watch.fd = fd;
    std::memcpy(reinterpret_cast<void*>(request.result), &state.next, sizeof(state.next));
    return st::SUCCESS;
}

namespace server {
bool NsiChanges::snapshot(const NsiTable& table, Keys& keys) {
    ifaddrs* list;
    if (::getifaddrs(&list)) return false;
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> snapshot(list, freeifaddrs);
    const bool ndis = table.module[2] == 0xeb004a11;
    const int family = table.module[2] == 0xeb004a00 ? AF_INET : AF_INET6;
    for (auto link = list; link; link = link->ifa_next) {
        if (!link->ifa_addr || link->ifa_addr->sa_family != AF_PACKET) continue;
        auto index = reinterpret_cast<sockaddr_ll*>(link->ifa_addr)->sll_ifindex;
        u64 luid = nsi_link_luid(index, link->ifa_flags & IFF_LOOPBACK ? 24 : 6);
        auto key = std::vector<u8>(sizeof(luid));
        std::memcpy(key.data(), &luid, sizeof(luid));
        if (ndis) {
            keys.insert(std::move(key));
            continue;
        }
        for (auto addr = list; addr; addr = addr->ifa_next) {
            if (!addr->ifa_addr || addr->ifa_addr->sa_family != family || std::strcmp(addr->ifa_name, link->ifa_name))
                continue;
            if (table.table == 7) {
                keys.insert(std::move(key));
                break;
            }
            // IPv4 address keys have four bytes of tail padding on x64.
            key.resize(family == AF_INET ? 16 : 24);
            if (family == AF_INET)
                std::memcpy(key.data() + 8, &reinterpret_cast<sockaddr_in*>(addr->ifa_addr)->sin_addr, 4);
            else std::memcpy(key.data() + 8, &reinterpret_cast<sockaddr_in6*>(addr->ifa_addr)->sin6_addr, 16);
            keys.insert(key);
        }
    }
    return true;
}

NTSTATUS NsiChanges::subscribe(Server& server, u64 listener, const NsiTable& table, int& fd) {
    const auto module = table.module[2];
    const bool ip = module == 0xeb004a00 || module == 0xeb004a01;
    if ((table.module[0] & 0xffff) != 24 || table.module[1] != 1 ||
        (!(module == 0xeb004a11 && table.table <= 1) && !(ip && (table.table == 7 || table.table == 10))))
        return st::NOT_SUPPORTED;
    if (watches.size() >= 1024) return st::INSUFFICIENT_RESOURCES;
    if (routes < 0) {
        routes = ::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
        sockaddr_nl address{};
        address.nl_family = AF_NETLINK;
        address.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR;
        if (routes < 0 || ::bind(routes, reinterpret_cast<sockaddr*>(&address), sizeof(address))) {
            server.close_fd(routes);
            return st::UNSUCCESSFUL;
        }
        server.watch_fd(routes);
    }
    int pipe[2];
    if (::pipe2(pipe, O_NONBLOCK | O_CLOEXEC)) {
        if (watches.empty()) server.close_fd(routes);
        return st::INSUFFICIENT_RESOURCES;
    }
    Subscription sub{listener, table};
    auto [it, fresh] = snapshots.try_emplace(sub);
    if (fresh && !snapshot(table, it->second.keys)) {
        snapshots.erase(it);
        if (watches.empty()) server.close_fd(routes);
        ::close(pipe[0]);
        ::close(pipe[1]);
        return st::UNSUCCESSFUL;
    }
    ++it->second.count;
    watches.emplace(pipe[0], sub);
    server.watch_fd(pipe[0]);
    fd = pipe[1];
    return st::SUCCESS;
}

bool NsiChanges::dispatch(Server& server, int fd) {
    if (fd != routes) {
        auto watch = watches.extract(fd);
        if (!watch) return false;
        server.close_fd(fd);
        auto it = snapshots.find(watch.mapped());
        if (!--it->second.count) snapshots.erase(it);
        if (watches.empty()) server.close_fd(routes);
        return true;
    }
    // Resnapshot on a burst (including ENOBUFS) rather than treating every
    // RTM_NEWLINK as an addition. Never block the broker waiting for a reply.
    char data[8192];
    for (int i = 0; i < 32 && ::recv(fd, data, sizeof(data), MSG_DONTWAIT) > 0; ++i) {}
    for (auto& [sub, before] : snapshots) {
        Keys current;
        if (!snapshot(sub.table, current)) continue;
        for (auto& key : before.keys)
            if (!current.contains(key)) server.nsi_change(sub.listener, sub.table, key, 2);
        for (auto& key : current)
            if (!before.keys.contains(key)) server.nsi_change(sub.listener, sub.table, key, 1);
        before.keys = std::move(current);
    }
    return true;
}
} // namespace server
} // namespace nt
