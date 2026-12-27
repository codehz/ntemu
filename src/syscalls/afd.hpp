#pragma once
#include <sys/socket.h>
#include <netinet/in.h>
#include "syscall.hpp"

namespace nt {
struct SocketMessage {
    bool sending = false;
    int flags = 0;
    sockaddr_in destination{};
    msghdr msg{};
    std::vector<iovec> buffers;
    u32* address_length = nullptr;
};
NTSTATUS afd_open(std::shared_ptr<File>& file, u64 ea, u32 size);
NTSTATUS afd_poll(u64 in, u32 size, u64 out, u32 capacity, u64& info);
NTSTATUS afd_ioctl(File& file, Call& c, u64& info, std::unique_ptr<SocketMessage>& pending);
}  // namespace nt
