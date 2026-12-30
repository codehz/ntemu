#include "file_completion.hpp"

#include <mutex>

#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"

namespace nt {

bool event_signal(u64 event) {
    if (!event) return false;
    NTSTATUS es;
    if (auto ev = ref_as<Event>(event & ~1ull, ObjType::Event, es)) {
        if (ev->sync_fd >= 0) ntsync::event_set(ev->sync_fd);
        return true;
    }
    return false;
}

void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info) {
    put_iosb(iosb, s, info);
    event_signal(event);
}

NTSTATUS pin_completion(File& file, u64& port, u64& key) {
    if (transferable(file)) return client().file_completion(file.server_obj, 0, port, key);
    if (!file.completion_port) return st::SUCCESS;
    port = file.completion_port->server_obj;
    key = file.completion_key;
    return client().acquire_object(port);
}

void complete_io(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine, u64 apc_context,
                 u64 iosb, NTSTATUS status, u64 info, bool async_handle) {
    publish_io(*f, {event_raw, apc_routine, apc_context, iosb}, IoDisposition::CompletedInline,
               status, info, async_handle);
}

// Pending denotes the original disposition, not the final status. Its targets
// were pinned at submission; never resolve guest handles on the ring thread.
void publish_io(File& file, IoCompletion request, IoDisposition disposition, NTSTATUS status,
                u64 info, bool async_handle, PendingTargets targets) {
    if (disposition == IoDisposition::Rejected ||
        (disposition == IoDisposition::CompletedInline && file.dev == File::Dev::Afd && !ok(status))) {
        put_iosb(request.iosb, status, info);
        return;
    }
    bool pending = disposition == IoDisposition::Pending;
    u32 modes = file.notification_modes.load();
    if (!pending && async_handle && request.wants_port() && !(ok(status) && (modes & File::skip_port_on_success))) {
        std::lock_guard lk(file.mu);
        if (!ok(pin_completion(file, request.port, request.key))) request.port = 0;
    }
    put_iosb(request.iosb, status, info);
    if (!pending) event_signal(request.event_raw);
    else if (targets.event && targets.event->sync_fd >= 0) ntsync::event_set(targets.event->sync_fd);
    if (file.sync_fd >= 0 && !(modes & File::skip_handle_event)) ntsync::event_set(file.sync_fd);
    if (request.routine && (pending || ok(status))) {
        UserApc apc{request.routine, request.context, request.iosb, 0};
        if (pending) {
            if (targets.thread) enqueue_apc(*targets.thread, apc);
        } else if (auto thread = thread_ref()) enqueue_apc(*thread, apc);
    }
    if (request.port) {
        auto& c = client();
        if (!pending || ok(c.attach_factory(targets.pid, targets.auth))) {
            c.post_completion(request.port, CompletionPacket{request.key, request.context, {status, info}});
            c.release_object(request.port);
        }
        if (pending) c.disconnect();
    }
}

}  // namespace nt
