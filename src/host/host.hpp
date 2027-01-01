#pragma once
#include "nt.hpp"

namespace nt {
enum class Identity { System, Authority, Logon };
int run_csr_host(u64 pid, u64 auth);
}
