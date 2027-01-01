#pragma once
#include "nt.hpp"
#include <vector>

namespace nt {
inline u64 nsi_link_luid(u32 index, u32 type) {
    return (u64(type) << 48) | (u64(index & 0xffffff) << 24);
}
NTSTATUS nsi_ioctl(u32 code, u64 input, u32 length);
struct File;
NTSTATUS nsi_subscription(File& file, u32 code, u64 input, u32 length);
}
