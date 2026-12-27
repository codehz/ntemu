#pragma once
#include <optional>
#include <string_view>

#include "ipc.hpp"

namespace nt {
struct Port;

namespace local_rpc {
struct Message {
    u16 length, total, type, info;
    u64 pid, tid;
    u32 id, pad;
    u64 view;
};
static_assert(sizeof(Message) == 40);

struct Exchange {
    u64 send, receive, length, send_attrs, receive_attrs;
    bool asynchronous;
    NTSTATUS (*context)(u64 attrs, u64& message, u64& security);
    NTSTATUS (*deliver)(u64 port, u64 attrs, Ipc& io, u64 message);
};

// An unmatched name falls through to the broker.
std::optional<NTSTATUS> connect(std::u16string_view name, u64 out, bool sync);
bool is_local(Port& port);
NTSTATUS exchange(Port& port, Exchange args, Message header, Ipc& io, u32 capacity);
NTSTATUS create_context(Port& port, u64 attributes);
NTSTATUS delete_context(Port& port, u64 handle);
NTSTATUS associate(Port& port, u64 attributes, u32 size);
}  // namespace local_rpc

}  // namespace nt
