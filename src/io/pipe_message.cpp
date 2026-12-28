#include "pipe_message.hpp"

#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>

#include "fs.hpp"
#include "object.hpp"

namespace nt {
namespace {
// Each seqpacket carries a length and (for nonempty messages) a memfd.
// A fixed-size envelope avoids AF_UNIX's datagram size limit. MSG_PEEK
// duplicates the same open file description, so its offset is the unread
// cursor even across handle transfers. Leave it queued until the last byte
// so poll still sees a partially consumed message.
struct PipePacket {
    u32 length = 0;
    int fd = -1;
    ~PipePacket() { if (fd >= 0) ::close(fd); }

    NTSTATUS transfer(int socket, bool sending) {
        iovec io{&length, sizeof(length)};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        msghdr msg{};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        if (!sending || fd >= 0) {
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
        }
        if (sending && fd >= 0) {
            auto* c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            c->cmsg_len = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        }
        ssize_t n;
        do {
            n = sending ? ::sendmsg(socket, &msg, MSG_DONTWAIT | MSG_NOSIGNAL)
                        : ::recvmsg(socket, &msg, MSG_PEEK | MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        } while (n < 0 && errno == EINTR);
        if (n < 0) return errno == EAGAIN ? st::PENDING : errno_status(errno);
        if (!n) return st::PIPE_BROKEN;
        if (!sending && length) {
            auto* c = CMSG_FIRSTHDR(&msg);
            if (!c || c->cmsg_type != SCM_RIGHTS) return st::INSUFFICIENT_RESOURCES;
            std::memcpy(&fd, CMSG_DATA(c), sizeof(fd));
        }
        return st::SUCCESS;
    }

    u32 remaining() const {
        return length ? length - static_cast<u32>(::lseek(fd, 0, SEEK_CUR)) : 0;
    }
};

}  // namespace

NTSTATUS pipe_message_try(File& f, u64 buf, u32 len, bool writing, u32& done) {
    PipePacket packet;
    if (writing) {
        packet.length = len;
        if (len) {
            packet.fd = ::memfd_create("pipe-message", MFD_CLOEXEC);
            if (packet.fd < 0) return errno_status(errno);
            for (u32 pos = 0; pos < len;) {
                ssize_t n = ::pwrite(packet.fd, gp<void>(buf + pos), len - pos, pos);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return errno_status(errno);
                pos += n;
            }
        }
        NTSTATUS s = packet.transfer(f.fd, true);
        if (s == st::SUCCESS) done = len;
        return s;
    }
    std::lock_guard lk(f.mu);
    NTSTATUS s = packet.transfer(f.fd, false);
    if (s != st::SUCCESS) return s;
    u32 remaining = packet.remaining();
    while (done < std::min(len, remaining)) {
        ssize_t n = ::read(packet.fd, gp<void>(buf + done), std::min(len, remaining) - done);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return errno_status(errno);
        if (!n) return st::PIPE_BROKEN;
        done += n;
    }
    if (done < remaining) return f.pipe_read_message ? st::BUFFER_OVERFLOW : st::SUCCESS;
    ssize_t n;
    do n = ::recv(f.fd, nullptr, 0, MSG_DONTWAIT); while (n < 0 && errno == EINTR);
    return n < 0 ? errno_status(errno) : st::SUCCESS;
}

NTSTATUS pipe_peek(File& f, PipePeek& out, u32 capacity, u32& copied) {
    std::lock_guard lk(f.mu);
    out = {3, 0, 0, 0};  // FILE_PIPE_CONNECTED_STATE
    if (!f.pipe_message) {
        if (::ioctl(f.fd, FIONREAD, &out.available) < 0) return errno_status(errno);
        char probe;
        void* dest = capacity ? static_cast<void*>(&out + 1) : &probe;
        ssize_t n;
        do n = ::recv(f.fd, dest, capacity ? capacity : 1, MSG_PEEK | MSG_DONTWAIT);
        while (n < 0 && errno == EINTR);
        if (n < 0) return errno == EAGAIN ? st::SUCCESS : errno_status(errno);
        if (!n) return st::PIPE_BROKEN;
        copied = capacity ? n : 0;
        return st::SUCCESS;
    }
    // Walk the envelopes without removing them. Only the first message
    // contributes data, but PeekNamedPipe reports the total across all.
    int offset = 0;
    if (::setsockopt(f.fd, SOL_SOCKET, SO_PEEK_OFF, &offset, sizeof(offset))) return errno_status(errno);
    NTSTATUS status = st::SUCCESS;
    for (;;) {
        PipePacket packet;
        NTSTATUS s = packet.transfer(f.fd, false);
        if (s != st::SUCCESS) {
            if (s != st::PENDING && !(s == st::PIPE_BROKEN && out.messages)) status = s;
            break;
        }
        out.available += packet.remaining();
        if (out.messages++) continue;
        out.first_length = out.available;
        if (capacity && out.first_length) {
            ssize_t n;
            do n = ::pread(packet.fd, &out + 1, std::min(capacity, out.first_length), packet.length - out.first_length);
            while (n < 0 && errno == EINTR);
            if (n < 0) {
                status = errno_status(errno);
                break;
            }
            copied = n;
        }
        if (copied < out.first_length) status = st::BUFFER_OVERFLOW;
    }
    offset = -1;
    ::setsockopt(f.fd, SOL_SOCKET, SO_PEEK_OFF, &offset, sizeof(offset));
    return status;
}

}  // namespace nt
