#pragma once
#include <sys/socket.h>
#include <netinet/in.h>
#include <functional>
#include <unistd.h>
#include "syscall.hpp"

namespace nt {
struct SocketMessage {
    bool sending = false;
    int flags = 0;
    sockaddr_in destination{};
    msghdr msg{};
    std::vector<iovec> buffers;
    u32* address_length = nullptr;
    bool connecting = false;
    socklen_t peer_length = sizeof(sockaddr_in);
    std::function<NTSTATUS(int, u32&)> accepted;
    int poll_fd = -1, timer_fd = -1;
    std::function<u32()> collect;
    ~SocketMessage() {
        if (poll_fd >= 0) ::close(poll_fd);
        if (timer_fd >= 0) ::close(timer_fd);
    }
};
NTSTATUS afd_open(std::shared_ptr<File>& file, u64 ea, u32 size);
NTSTATUS afd_poll(u64 in, u32 size, u64 out, u32 capacity, u64& info, std::unique_ptr<SocketMessage>& pending);
NTSTATUS afd_ioctl(File& file, Call& c, u64& info, std::unique_ptr<SocketMessage>& pending);
}  // namespace nt
