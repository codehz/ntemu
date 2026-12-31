#pragma once
#include "instance.hpp"

namespace nt {

// Runs the kernel server event loop on a Unix SOCK_SEQPACKET socket until the last
// client disconnects. Called by the hidden `--server` mode of the ntemu binary.
int run_server(const InstancePaths& paths);

}  // namespace nt
