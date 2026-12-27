#pragma once
#include "nt.hpp"

namespace nt {
inline constexpr const char16_t* service_ports[] = {
    u"\\RPC CONTROL\\NTSVCS", u"\\RPC CONTROL\\EPMAPPER", u"\\RPC CONTROL\\NTEMU-WINHTTP"
};
int run_host(u64 pid, u64 auth);
}
