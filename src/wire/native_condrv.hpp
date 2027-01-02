#pragma once
#include "abi/condrv.hpp"

namespace nt::condrv {
// conhost <-> driver (fd 4): inline server buffers. PENDING carries an eventfd.
struct NativeCommand {
    u32 code, length;
    u64 id;
    u32 offset;
    NTSTATUS status;
    u64 information;
};
struct NativeReply { NTSTATUS status; u32 length; };
} // namespace nt::condrv
