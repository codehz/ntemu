#pragma once
#include "nt.hpp"
#include <vector>

namespace nt {
NTSTATUS nsi_ioctl(u32 code, u64 input, u32 length);
// Keys of one NSI table, concatenated at a fixed stride and ordered. Host-side
// callers use it to detect key additions and removals without guest memory.
NTSTATUS nsi_key_snapshot(u32 module, u32 table, std::vector<u8>& keys, u32& stride);
}
