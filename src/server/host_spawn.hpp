#pragma once

#include <cstdint>
#include <string>
#include <sys/types.h>

namespace nt::server {

// All supplied descriptors remain owned by the caller.
pid_t spawn_host(pid_t parent, uint64_t boot, uint64_t pid, uint64_t auth, const char* role,
                 const std::string& root, int log, int input = -1, int output = -1,
                 int error = -1, int environment = -1, int diagnostic = 2, const std::string& console = {});

pid_t spawn_terminal(const std::string& sock, int log, std::string& error);

}  // namespace nt::server
