#pragma once
#include "lrpc.hpp"
#include <string_view>

namespace nt {
enum class Identity { User, System, LocalService, NetworkService };
inline const char* kind(Identity id) {
    if (id == Identity::LocalService) return "LocalService";
    return id == Identity::System ? "System" : id == Identity::NetworkService ? "NetworkService" : "User";
}
struct EndpointConfig {
    const char16_t* name;
    lrpc::Interface interface;
    Identity identity;
};
inline constexpr EndpointConfig endpoints[] = {
    {u"\\RPC CONTROL\\NTSVCS", {0x367abb81, 0x35f19844, 0xf09832ad, 0x03100038, 2}, Identity::System},
    {u"\\RPC CONTROL\\EPMAPPER", {0xe1af8308, 0x11c95d1f, 0x0008a491, 0xfaa0142b, 3}, Identity::NetworkService},
    {u"\\RPC CONTROL\\NTEMU-WINHTTP", {0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005}, Identity::LocalService},
};
inline u32 endpoint_mask(Identity id) {
    u32 mask = 0;
    for (size_t i = 0; i < std::size(endpoints); ++i)
        if (endpoints[i].identity == id) mask |= 1u << i;
    return mask;
}
int run_host(Identity id, u64 pid, u64 auth);
}
