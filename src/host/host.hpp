#pragma once
#include "lrpc.hpp"
#include <string_view>

namespace nt {
enum class Identity { System, Authority, Logon };
struct EndpointConfig {
    const char16_t* name;
    Identity identity;
    std::span<const u32> descriptor_sid{};
    bool optional = false;
};
// NT SERVICE\Dnscache, as required by DNSAPI's server security descriptor.
inline constexpr u32 dns_sid[] = {0x601, 0x05000000, 80, 0x333aa847, 0x34726f59,
                                  0x33761ecd, 0x44465ff6, 0x8e5f6dba};
// SspiCli requests this single ACE on ConnectPortEx, not a process SID.
inline constexpr u32 anonymous_logon[] = {0x101, 0x05000000, 7};
// Interfaces reserved for SCM-launched image services. Fixed listeners
// must be created by the corresponding service, never a native host.
struct ServiceInterface {
    lrpc::Interface interface;
    const char16_t* name;
    u32 account;
    const char16_t* port = nullptr;
    std::span<const u32> sid{};
};
inline constexpr ServiceInterface nsi_interface{
    {0x7ea70bcf, 0x4f6a48af, 0x446a6889, 0xfad55407, 1}, u"NSI", 19};
inline constexpr ServiceInterface winhttp_interface{
    {0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005}, u"WINHTTPAUTOPROXYSVC", 19};
inline constexpr ServiceInterface service_interfaces[] = {
    nsi_interface,
    winhttp_interface,
    {{}, u"FONTCACHE", 19, u"\\BASENAMEDOBJECTS\\FONTCACHEPORT"},
    {{0x45776b01, 0x44855956, 0x28f4809f, 0x2901d6f7, 2}, u"DNSCACHE", 20,
     u"\\RPC CONTROL\\DNSRESOLVER", dns_sid},
    {{}, u"DCOMLAUNCH", 18, u"\\RPC CONTROL\\ACTKERNEL", anonymous_logon},
    {{0xe1af8308, 0x11c95d1f, 0x0008a491, 0xfaa0142b, 3}, u"RPCEPTMAPPER", 20,
     u"\\RPC CONTROL\\EPMAPPER", anonymous_logon},
};
inline constexpr EndpointConfig endpoints[] = {
    {u"\\RPC CONTROL\\NTSVCS", Identity::System},
    {u"\\RPC CONTROL\\LSASSPIRPC", Identity::Authority, anonymous_logon},
    {u"\\RPC CONTROL\\LSAPOLICYLOOKUP", Identity::Authority, anonymous_logon},
    {u"\\RPC CONTROL\\LSARPC_ENDPOINT", Identity::Authority, anonymous_logon, true},
    {u"\\RPC CONTROL\\SAMSS LPC", Identity::Authority, anonymous_logon, true},
};
static_assert(std::size(endpoints) <= 32); // Published as a u32 listener mask.
int run_csr_host(u64 pid, u64 auth);
}
