#pragma once
#include <span>
#include "abi/condrv.hpp"
#include "object.hpp"
#include "wire/condrv.hpp"

namespace nt::condrv {
NTSTATUS submit(const File& target, Function fn, std::span<const u8> input, std::span<u8> output, u64& info);
NTSTATUS user_io(File&, u64 in, u32 in_len, u64& info);
NTSTATUS raw_io(File&, bool write, u64 buf, u32 len, u64& info);
NTSTATUS server_io(File&, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
} // namespace nt::condrv
