#pragma once

#include <memory>

#include "nt.hpp"

namespace nt {

struct File;

struct DirectoryWatch;
struct SocketMessage;

NTSTATUS cancel_file_ops(File& f, u64 request, u64 issuer = 0, bool closing = false);
NTSTATUS submit_pending(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                        u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing = false, u32 sent = 0,
                        u64 offset = 0, int range_fd = -1, std::shared_ptr<DirectoryWatch> watch = {});
NTSTATUS submit_console(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                        u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing);
NTSTATUS submit_socket(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                       u64 apc_context, u64 iosb, u32 sent, std::unique_ptr<SocketMessage> message);

}  // namespace nt
