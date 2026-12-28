#pragma once
#include "ipc.hpp"

namespace nt {
struct Port;
NTSTATUS ipc_capture(Port* port, u64 attrs, Ipc& io, bool* released = nullptr);
NTSTATUS ipc_context(u64 attrs, u64& message, u64& security);
NTSTATUS ipc_deliver(u64 port_id, u64 attrs, Ipc& io, u64 message = 0);
void ipc_cleanup(u64 port_id);
}  // namespace nt
