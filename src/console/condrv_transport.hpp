#pragma once
#include <memory>
#include <span>
#include "abi/condrv.hpp"
#include "object.hpp"
#include "wire/condrv.hpp"

namespace nt::condrv {
NTSTATUS enqueue(const File& target, Function fn, std::span<const u8> input,
                 std::span<const u8> output, u64& id, int& notify);
NTSTATUS take(const File& target, u64 id, std::span<u8> output, u64& info);
void cancel(const File& target, u64 id);

struct RawRequest {
    std::unique_ptr<u8[]> bytes;
    u64 id = 0;
    int notify = -1;
    ~RawRequest();
    NTSTATUS start(const File& file, bool write, u64 buf, u32 len);
    NTSTATUS finish(const File& file, bool write, u64 buf, u32 len, u32& transferred);
};

NTSTATUS submit(const File& target, Function fn, std::span<const u8> input, std::span<u8> output, u64& info);
NTSTATUS user_io(File&, u64 in, u32 in_len, u64& info);
NTSTATUS raw_io(File&, bool write, u64 buf, u32 len, u64& info);
NTSTATUS server_io(File&, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
} // namespace nt::condrv
