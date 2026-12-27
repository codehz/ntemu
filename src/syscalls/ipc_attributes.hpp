#pragma once
#include "ipc.hpp"

namespace nt {
NTSTATUS ipc_capture(u64 port_id, u64 attrs, Ipc& io);
NTSTATUS ipc_deliver(u64 port_id, u64 attrs, Ipc& io);
void ipc_cleanup(u64 port_id);
}  // namespace nt
