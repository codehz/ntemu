#include "control.hpp"

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <utility>

namespace nt::control {
namespace {

constexpr uint32_t magic = 0x4345544e;  // NTEC
constexpr uint32_t version = 2;
constexpr size_t max_profile = 64;
constexpr size_t max_data = 128 * 1024;
constexpr size_t max_fds = 16;

struct Header {
    uint32_t magic, version;
    Op op;
    uint32_t status;
    uint64_t boot, pid;
    uint32_t size;
    uint16_t count, profile_size;  // Profile bytes precede the operation payload.
};
static_assert(sizeof(Header) == 40);

void close_preserving_errno(int fd) {
    int saved = errno;
    ::close(fd);
    errno = saved;
}

sockaddr_un address(int dirfd) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/thread-self/fd/%d/%s", dirfd, socket_name);
    return addr;
}

}  // namespace

Packet::~Packet() {
    for (int fd : fds) {
        if (fd >= 0) close_preserving_errno(fd);
    }
}

Packet& Packet::operator=(Packet&& other) noexcept {
    if (this != &other) {
        Packet old(std::move(*this));
        op = other.op;
        status = other.status;
        boot = other.boot;
        pid = other.pid;
        profile = std::move(other.profile);
        data = std::move(other.data);
        fds = std::move(other.fds);
    }
    return *this;
}

bool send(int sock, Op op, uint32_t status, uint64_t boot, uint64_t pid,
          std::string_view data, std::span<const int> fds, std::string_view profile) {
    if (op > Op::Error) {
        errno = EINVAL;
        return false;
    }
    if (data.size() > max_data || fds.size() > max_fds || profile.size() > max_profile) {
        errno = EMSGSIZE;
        return false;
    }
    Header h{magic, version, op, status, boot, pid, static_cast<uint32_t>(data.size()),
             static_cast<uint16_t>(fds.size()), static_cast<uint16_t>(profile.size())};
    iovec iov[] = {{&h, sizeof(h)}, {const_cast<char*>(profile.data()), profile.size()},
                   {const_cast<char*>(data.data()), data.size()}};
    msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = 3;
    alignas(cmsghdr) char control[CMSG_SPACE(max_fds * sizeof(int))]{};
    if (!fds.empty()) {
        msg.msg_control = control;
        msg.msg_controllen = CMSG_SPACE(fds.size_bytes());
        cmsghdr* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(fds.size_bytes());
        std::memcpy(CMSG_DATA(c), fds.data(), fds.size_bytes());
    }
    ssize_t n;
    do {
        n = ::sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return n == static_cast<ssize_t>(sizeof(h) + profile.size() + data.size());
}

bool receive(int sock, Packet& out) {
    return receive(sock, out, 0);
}

bool receive(int sock, Packet& out, int flags) {
    if (flags & ~MSG_DONTWAIT) {
        errno = EINVAL;
        return false;
    }
    Header h{};
    char data[max_profile + max_data];
    iovec iov[] = {{&h, sizeof(h)}, {data, sizeof(data)}};
    alignas(cmsghdr) char control[CMSG_SPACE(max_fds * sizeof(int))];
    msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    Packet packet;
    packet.fds.reserve(max_fds);
    ssize_t n;
    do {
        n = ::recvmsg(sock, &msg, flags | MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return false;

    // Even a zero-length or truncated record can install SCM_RIGHTS. Adopt
    // every descriptor before validating the record or allocating its body.
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        size_t offset = reinterpret_cast<const char*>(c) - control;
        if (c->cmsg_len < CMSG_LEN(0) || c->cmsg_len > msg.msg_controllen - offset) {
            errno = EPROTO;
            return false;
        }
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
        size_t bytes = c->cmsg_len - CMSG_LEN(0);
        if (bytes % sizeof(int) != 0) {
            errno = EPROTO;
            return false;
        }
        if (!bytes) continue;
        size_t first = packet.fds.size();
        packet.fds.resize(first + bytes / sizeof(int));
        std::memcpy(packet.fds.data() + first, CMSG_DATA(c), bytes);
    }
    if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
        errno = EMSGSIZE;
        return false;
    }
    if (n < static_cast<ssize_t>(sizeof(h)) || h.magic != magic || h.version != version ||
        h.op > Op::Error || h.profile_size > max_profile || h.size > max_data ||
        sizeof(h) + h.profile_size + h.size != static_cast<size_t>(n) || h.count != packet.fds.size()) {
        errno = n == 0 ? ECONNRESET : EPROTO;
        return false;
    }
    packet.op = h.op;
    packet.status = h.status;
    packet.boot = h.boot;
    packet.pid = h.pid;
    packet.profile.assign(data, h.profile_size);
    packet.data.assign(data + h.profile_size, h.size);
    out = std::move(packet);
    return true;
}

int connect_instance(const std::string& directory) {
    int dirfd = ::open(directory.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return -1;
    int sock = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (sock >= 0) {
        auto addr = address(dirfd);
        if (::connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
            close_preserving_errno(sock);
            sock = -1;
        }
    }
    close_preserving_errno(dirfd);
    return sock;
}

int listen_instance(int dirfd) {
    int sock = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sock < 0) return -1;
    auto addr = address(dirfd);
    // Linux derives the bound node's initial permissions from the socket.
    // Set them before bind without changing the process-wide umask, then
    // restore owner access even if the umask removed it.
    if (::fchmod(sock, 0600) < 0 || ::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
        close_preserving_errno(sock);
        return -1;
    }
    if (::fchmodat(dirfd, socket_name, 0600, 0) < 0 || ::listen(sock, SOMAXCONN) < 0) {
        int saved = errno;
        ::unlinkat(dirfd, socket_name, 0);
        ::close(sock);
        errno = saved;
        return -1;
    }
    return sock;
}

}  // namespace nt::control
