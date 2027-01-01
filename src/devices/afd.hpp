#pragma once
#include <sys/socket.h>
#include <netinet/in.h>
#include <functional>
#include <unistd.h>
#include "object.hpp"

namespace nt {
u64 watch_socket(int fd, short mask, std::function<void(int)> notify);
void unwatch_socket(u64 id);
// Windows and Linux share IPv4/IPv6 sockaddr layouts, but not AF_INET6.
constexpr u16 kWinInet6 = 23;
void export_address(void* dest, const sockaddr_storage& address, socklen_t len);
struct SocketMessage {
    bool sending = false;
    int flags = 0;
    sockaddr_storage destination{};
    void* source = nullptr;
    msghdr msg{};
    std::vector<iovec> buffers;
    // The kernel may retain this storage until an overlapped receive completes.
    alignas(cmsghdr) u8 control[CMSG_SPACE(sizeof(in6_pktinfo)) + CMSG_SPACE(sizeof(in_pktinfo))]{};
    u8* control_out = nullptr;
    u32 control_capacity = 0;
    u32 *control_length = nullptr, *message_flags = nullptr;
    void finish_message();
    // Advance only the private descriptor snapshot, never the guest WSABUFs.
    bool advance_send(size_t bytes) {
        while (msg.msg_iovlen) {
            auto& part = *msg.msg_iov;
            if (bytes < part.iov_len) {
                part.iov_base = static_cast<u8*>(part.iov_base) + bytes;
                part.iov_len -= bytes;
                return true;
            }
            bytes -= part.iov_len;
            ++msg.msg_iov;
            --msg.msg_iovlen;
        }
        return false;
    }
    u32* address_length = nullptr;
    bool connecting = false;
    std::shared_ptr<File> connect_target;
    std::function<void(NTSTATUS)> connected;
    socklen_t peer_length = sizeof(destination);
    std::function<NTSTATUS(int, u32&)> accepted;
    // AcceptEx owns the new descriptor until the optional first read succeeds.
    int accepted_fd = -1;
    std::function<NTSTATUS()> attach;
    int poll_fd = -1, timer_fd = -1;
    std::function<u32()> collect;
    ~SocketMessage() {
        if (accepted_fd >= 0) ::close(accepted_fd);
        if (poll_fd >= 0) ::close(poll_fd);
        if (timer_fd >= 0) ::close(timer_fd);
    }
};
NTSTATUS socket_error(int error);
NTSTATUS afd_open(std::shared_ptr<File>& file, u64 ea, u32 size);
NTSTATUS afd_poll(u64 in, u32 size, u64 out, u32 capacity, u64& info, std::unique_ptr<SocketMessage>& pending);
NTSTATUS afd_ioctl(File& file, u32 code, u64 in, u32 size, u64 out, u32 capacity,
                   u64& info, std::unique_ptr<SocketMessage>& pending);
}  // namespace nt
