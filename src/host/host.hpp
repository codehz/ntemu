#pragma once
#include "lrpc.hpp"
#include <string_view>

namespace nt {
enum class Identity { System, LocalService, NetworkService, Authority, Logon };
inline const char* kind(Identity id) {
    if (id == Identity::Logon) return "logon";
    if (id == Identity::Authority) return "lsass";
    if (id == Identity::LocalService) return "LocalService";
    return id == Identity::System ? "System" : "NetworkService";
}
enum class ServiceKind { Scm, EndpointMapper, WinHttp, DnsResolver, Image };
enum class Execution { Inline, ProxyWorker };
struct EndpointConfig {
    const char16_t* name;
    lrpc::Interface interface;
    Identity identity;
    ServiceKind service;
    Execution execution;
    std::u16string_view service_name{};
    std::span<const u32> descriptor_sid{};
    const char16_t* listener_name = name;
    bool optional = false;
};
inline constexpr char16_t winhttp_endpoint[] = u"\\RPC CONTROL\\NTEMU-WINHTTP";
// NT SERVICE\Dnscache, as required by DNSAPI's server security descriptor.
inline constexpr u32 dns_sid[] = {0x601, 0x05000000, 80, 0x333aa847, 0x34726f59,
                                  0x33761ecd, 0x44465ff6, 0x8e5f6dba};
// SspiCli requests this single ACE on ConnectPortEx, not a process SID.
inline constexpr u32 anonymous_logon[] = {0x101, 0x05000000, 7};
// Dynamic EPM registrations reserved for SCM-launched image services. The
// interface selects a service, never a port name or a command line.
struct ServiceInterface {
    lrpc::Interface interface;
    const char16_t* name;
    u32 account;
};
inline constexpr ServiceInterface nsi_interface{
    {0x7ea70bcf, 0x4f6a48af, 0x446a6889, 0xfad55407, 1}, u"NSI", 19};
inline constexpr ServiceInterface service_interfaces[] = {nsi_interface};
inline constexpr EndpointConfig endpoints[] = {
    {u"\\RPC CONTROL\\NTSVCS", {0x367abb81, 0x35f19844, 0xf09832ad, 0x03100038, 2},
     Identity::System, ServiceKind::Scm, Execution::Inline},
    {u"\\RPC CONTROL\\EPMAPPER", {0xe1af8308, 0x11c95d1f, 0x0008a491, 0xfaa0142b, 3},
     Identity::NetworkService, ServiceKind::EndpointMapper, Execution::Inline, u"RPCEPTMAPPER"},
    {winhttp_endpoint, {0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005},
     Identity::LocalService, ServiceKind::WinHttp, Execution::ProxyWorker, u"WINHTTPAUTOPROXYSVC"},
    {u"\\RPC CONTROL\\DNSRESOLVER", {0x45776b01, 0x44855956, 0x28f4809f, 0x2901d6f7, 2},
     Identity::NetworkService, ServiceKind::DnsResolver, Execution::Inline, u"DNSCACHE", dns_sid},
    {u"\\RPC CONTROL\\LSASSPIRPC", {0x4f32adc8, 0x4a046052, 0x3c290187, 0xf09620cf, 1},
     Identity::Authority, ServiceKind::Image, Execution::Inline, {}, anonymous_logon, u"\\RPC Control\\lsasspirpc"},
    {u"\\RPC CONTROL\\LSAPOLICYLOOKUP", {0xfb8a0729, 0x46582d04, 0xb42793be, 0xac3f55ad, 1},
     Identity::Authority, ServiceKind::Image, Execution::Inline, {}, anonymous_logon, u"\\RPC Control\\lsapolicylookup"},
    {u"\\RPC CONTROL\\LSARPC_ENDPOINT", {0x12345778, 0xabcd1234, 0x230100ef, 0xab896745, 0},
     Identity::Authority, ServiceKind::Image, Execution::Inline, {}, anonymous_logon, u"\\RPC Control\\LSARPC_ENDPOINT", true},
    {u"\\RPC CONTROL\\SAMSS LPC", {0x12345778, 0xabcd1234, 0x230100ef, 0xac896745, 1},
     Identity::Authority, ServiceKind::Image, Execution::Inline, {}, anonymous_logon, u"\\RPC Control\\samss lpc", true},
};
static_assert(std::size(endpoints) <= 32); // Published as a u32 listener mask.
inline u32 endpoint_mask(Identity id) {
    u32 mask = 0;
    for (size_t i = 0; i < std::size(endpoints); ++i)
        if (endpoints[i].identity == id) mask |= 1u << i;
    return mask;
}
int run_host(Identity id, u64 pid, u64 auth);
int run_csr_host(u64 pid, u64 auth);
}
