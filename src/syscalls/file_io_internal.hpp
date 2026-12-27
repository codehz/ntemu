#pragma once

#include "afd.hpp"
#include "file_internal.hpp"

namespace nt {

struct DirectoryWatch;

struct PipePeek {
    u32 state, available, messages, first_length;
};

bool event_signal(u64 event);
void complete_io(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine, u64 apc_context,
                 u64 iosb, NTSTATUS status, u64 info, bool async_handle);
NTSTATUS pipe_peek(File& f, PipePeek& out, u32 capacity, u32& copied);
NTSTATUS cancel_file_ops(File& f, u64 request, u64 issuer = 0, bool closing = false);
NTSTATUS submit_pending(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                        u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing = false, u32 sent = 0,
                        u64 offset = 0, std::unique_ptr<SocketMessage> message = {}, int range_fd = -1,
                        std::shared_ptr<DirectoryWatch> watch = {});

}  // namespace nt
