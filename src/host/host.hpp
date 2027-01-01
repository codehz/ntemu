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
// SspiCli requests this single ACE on ConnectPortEx, not a process SID.
inline constexpr u32 anonymous_logon[] = {0x101, 0x05000000, 7};
// Interfaces reserved for SCM-launched image services. Fixed listeners
// must be created by the corresponding service, never a native host.
struct ServiceInterface {
    const char16_t* name;
    u32 account;
    const char16_t* port = nullptr;
    bool anonymous = false;
};
inline constexpr ServiceInterface service_interfaces[] = {
    {u"FONTCACHE", 19, u"\\BASENAMEDOBJECTS\\FONTCACHEPORT"},
    {u"DNSCACHE", 20, u"\\RPC CONTROL\\DNSRESOLVER"},
    {u"DCOMLAUNCH", 18, u"\\RPC CONTROL\\ACTKERNEL", true},
    {u"RPCEPTMAPPER", 20, u"\\RPC CONTROL\\EPMAPPER", true},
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
