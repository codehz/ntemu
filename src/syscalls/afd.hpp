#pragma once
#include <sys/socket.h>
#include "syscall.hpp"

namespace nt {
struct Datagram {
    msghdr msg{};
    std::vector<iovec> buffers;
    u32* address_length = nullptr;
};
NTSTATUS afd_open(std::shared_ptr<File>& file, u64 ea, u32 size);
NTSTATUS afd_ioctl(File& file, Call& c, u64& info, std::unique_ptr<Datagram>& receive);
}  // namespace nt
