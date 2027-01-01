#pragma once
#include "instance.hpp"

namespace nt {

// The private setup boots stop immediately after verifying the account.
int run_server(const InstancePaths& paths, const std::string& profile, bool account_only, int listener, int private_fd);

}  // namespace nt
