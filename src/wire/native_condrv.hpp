#pragma once
#include "abi/condrv.hpp"

namespace nt::condrv {
// Private SOCK_SEQPACKET channels inherited by the isolated driver process.
// Runtime <-> driver (fd 3): descriptor + optional shared input/output memfd.
// Work id zero stops the device; function zero cancels a client IRP. Result
// id zero reports the first host read (SUCCESS) or host exit (PIPE_DISCONNECTED).
struct NativeWork { Descriptor descriptor; };
struct NativeResult { u64 id; NTSTATUS status; u32 reserved; u64 information; };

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
