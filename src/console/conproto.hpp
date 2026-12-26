// Wire messages between a guest process and its console host.
#pragma once
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "protocol.hpp"

namespace nt {
namespace conproto {

enum Op : u32 {
    Attach = 1,
    Detach = 2,
    RawRead = 3,
    RawWrite = 4,
    Issue = 5,
    GetServerPid = 6,
    Ping = 7,
};

inline bool write_all(int fd, const void* p, size_t n) {
    const auto* b = static_cast<const char*>(p);
    while (n) {
        ssize_t r = ::write(fd, b, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        b += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

inline bool read_all(int fd, void* p, size_t n) {
    auto* b = static_cast<char*>(p);
    while (n) {
        ssize_t r = ::read(fd, b, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        b += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

inline bool send_frame(int fd, u32 op, const std::vector<u8>& body) {
    u32 hdr[2] = {static_cast<u32>(body.size()), op};
    if (!write_all(fd, hdr, sizeof(hdr))) return false;
    return body.empty() || write_all(fd, body.data(), body.size());
}

inline bool recv_frame(int fd, u32& op, std::vector<u8>& body) {
    u32 hdr[2] = {};
    if (!read_all(fd, hdr, sizeof(hdr))) return false;
    if (hdr[0] > (64u << 20)) return false;
    op = hdr[1];
    body.resize(hdr[0]);
    return body.empty() || read_all(fd, body.data(), body.size());
}

}  // namespace conproto
}  // namespace nt
