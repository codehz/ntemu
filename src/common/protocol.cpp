#include "protocol.hpp"

#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace nt {
namespace proto {

void BufOut::wstr(const std::u16string& s) {
    w32(static_cast<u32>(s.size()));
    if (!s.empty()) raw(s.data(), s.size() * 2);
}

void BufOut::wbytes(const std::string& s) {
    w32(static_cast<u32>(s.size()));
    if (!s.empty()) raw(s.data(), s.size());
}

u64 BufIn::take(size_t len, u64 def) {
    if (!ok || at > n || len > n - at || len > sizeof(u64)) {
        ok = false;
        return def;
    }
    u64 v = 0;
    if (len) std::memcpy(&v, p + at, len);
    at += len;
    return v;
}

std::u16string BufIn::rstr() {
    u32 len = r32();
    if (!ok) return {};
    if (len > (n - at) / 2) {
        ok = false;
        return {};
    }
    std::u16string s(len, u'\0');
    if (len) std::memcpy(s.data(), p + at, static_cast<size_t>(len) * 2);
    at += static_cast<size_t>(len) * 2;
    return s;
}

std::string BufIn::rbytes() {
    u32 len = r32();
    if (!ok) return {};
    if (len > n - at) {
        ok = false;
        return {};
    }
    std::string s(reinterpret_cast<const char*>(p + at), len);
    at += len;
    return s;
}

struct Header {
    u32 size;
    u32 op;
};
static_assert(sizeof(Header) == kHeaderSize);

bool send_message(int sock, Op op, std::span<const u8> body, int fd) {
    if (body.size() > kMaxPayload) {
        errno = EMSGSIZE;
        return false;
    }
    Header h{static_cast<u32>(body.size()), static_cast<u32>(op)};
    iovec iov[2];
    iov[0].iov_base = &h;
    iov[0].iov_len = sizeof(h);
    iov[1].iov_base = const_cast<u8*>(body.data());
    iov[1].iov_len = body.size();
    msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = body.empty() ? 1 : 2;
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    if (fd >= 0) {
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        cmsghdr* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(c), &fd, sizeof(int));
    }
    ssize_t r;
    do {
        r = sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return false;
    if (static_cast<size_t>(r) == sizeof(h) + body.size()) return true;
    errno = EIO;
    return false;
}

bool recv_message(int sock, Op& op, std::span<const u8>& body, int& fd, std::span<u8> storage) {
    body = {};
    fd = -1;
    Header h{};
    iovec iov[2]{{&h, sizeof(h)}, {storage.data(), std::min(storage.size(), kMaxPayload)}};
    msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = storage.empty() ? 1 : 2;
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 2)] = {};
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t r;
    do {
        r = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return false;

    // Even a truncated record may already have installed SCM_RIGHTS.
    const bool truncated = msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC);
    bool valid = !truncated;
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
            valid = false;
            continue;
        }
        size_t offset = reinterpret_cast<const char*>(c) - cbuf;
        if (c->cmsg_len < CMSG_LEN(0) || c->cmsg_len > msg.msg_controllen - offset) {
            valid = false;
            continue;
        }
        size_t bytes = c->cmsg_len - CMSG_LEN(0);
        if (bytes % sizeof(int)) {
            valid = false;
            continue;
        }
        for (size_t i = 0; i < bytes; i += sizeof(int)) {
            int got;
            std::memcpy(&got, CMSG_DATA(c) + i, sizeof(got));
            if (fd < 0) fd = got;
            else {
                ::close(got);
                valid = false;
            }
        }
    }
    if (valid && static_cast<size_t>(r) >= sizeof(h) &&
        h.size == static_cast<size_t>(r) - sizeof(h)) {
        op = static_cast<Op>(h.op);
        body = storage.first(h.size);
        return true;
    }
    if (fd >= 0) ::close(fd);
    fd = -1;
    errno = truncated ? EMSGSIZE : r == 0 ? ECONNRESET : EPROTO;
    return false;
}

}  // namespace proto
}  // namespace nt
