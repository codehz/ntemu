#pragma once

#include <cstring>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>

namespace nt {

// A single-use abstract socket leaves no filesystem entry if either side dies.
// Both ends use the full, zero-padded sockaddr_un as the abstract name.
inline bool terminal_address(sockaddr_un& addr, std::string_view name) {
    if (!name.starts_with("ntemu-vt-") || name.size() >= sizeof(addr.sun_path)) return false;
    addr = {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path + 1, name.data(), name.size());
    return true;
}

}  // namespace nt
