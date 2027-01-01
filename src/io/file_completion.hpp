#pragma once

#include <memory>

#include "nt.hpp"

namespace nt {

struct File;
struct Event;
struct Thread;

enum class IoDisposition { Rejected, CompletedInline, Pending };

struct IoCompletion {
    u64 event_raw, routine, context, iosb;
    u64 port = 0, key = 0;
    bool wants_port() const { return !routine && context && !(event_raw & 1); }
};

struct PendingTargets {
    Event* event;
    Thread* thread;
    u64 pid, auth;
};

// Only the host ring consumer may attach its thread-local client this way.
bool attach_pending_io(u64 pid, u64 auth);

void publish_io(File& file, IoCompletion request, IoDisposition disposition, NTSTATUS status,
                u64 info, bool async_handle, PendingTargets targets = {});

bool event_signal(u64 event);
void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info);
void complete_io(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine, u64 apc_context,
                 u64 iosb, NTSTATUS status, u64 info, bool async_handle);

// Called with File::mu held. Posting consumes the pin; roll it back on submission failure.
NTSTATUS pin_completion(File& file, u64& port, u64& key);

}  // namespace nt
