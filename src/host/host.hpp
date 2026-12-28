#pragma once
#include "lrpc.hpp"
#include <string_view>

namespace nt {
enum class Identity { User, System, LocalService, NetworkService };
inline const char* kind(Identity id) {
    if (id == Identity::LocalService) return "LocalService";
    return id == Identity::System ? "System" : id == Identity::NetworkService ? "NetworkService" : "User";
}
enum class ServiceKind { Scm, EndpointMapper, WinHttp, DnsResolver };
enum class Execution { Inline, ProxyWorker };
struct EndpointConfig {
    const char16_t* name;
    lrpc::Interface interface;
    Identity identity;
    ServiceKind service;
    Execution execution;
};
inline constexpr char16_t winhttp_endpoint[] = u"\\RPC CONTROL\\NTEMU-WINHTTP";
inline constexpr EndpointConfig endpoints[] = {
    {u"\\RPC CONTROL\\NTSVCS", {0x367abb81, 0x35f19844, 0xf09832ad, 0x03100038, 2},
     Identity::System, ServiceKind::Scm, Execution::Inline},
    {u"\\RPC CONTROL\\EPMAPPER", {0xe1af8308, 0x11c95d1f, 0xfaa0142b, 0x0008a491, 3},
     Identity::NetworkService, ServiceKind::EndpointMapper, Execution::Inline},
    {winhttp_endpoint, {0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005},
     Identity::LocalService, ServiceKind::WinHttp, Execution::ProxyWorker},
    {u"\\RPC CONTROL\\DNSRESOLVER", {0x45776b01, 0x44855956, 0x28f4809f, 0x2901d6f7, 2},
     Identity::NetworkService, ServiceKind::DnsResolver, Execution::Inline},
};
static_assert(std::size(endpoints) <= 32); // Published as a u32 listener mask.
inline u32 endpoint_mask(Identity id) {
    u32 mask = 0;
    for (size_t i = 0; i < std::size(endpoints); ++i)
        if (endpoints[i].identity == id) mask |= 1u << i;
    return mask;
}
int run_host(Identity id, u64 pid, u64 auth);
}
