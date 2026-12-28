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

static void post_iocp_direct(u64 server_obj, u64 key, u64 context, NTSTATUS status, u64 info) {
    if (!server_obj) return;
    client().post_completion(server_obj, CompletionPacket{key, context, {status, info}});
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
    u64 port = 0, key = 0;
    // A successful inline request can be handled by the issuer instead of the
    // port. Requests returned as STATUS_PENDING still post in finish_pending.
    u32 modes = f->notification_modes.load();
    bool skip_port = ok(status) && (modes & File::skip_port_on_success);
    if (async_handle && !skip_port && !apc_routine && apc_context && !(event_raw & 1)) {
        std::lock_guard lk(f->mu);
        if (!ok(pin_completion(*f, port, key))) port = 0;
    }
    put_iosb(iosb, status, info);
    if (event_raw) event_signal(event_raw);
    if (f->sync_fd >= 0 && !(modes & File::skip_handle_event)) ntsync::event_set(f->sync_fd);
    if (apc_routine && ok(status)) {
        if (auto th = thread_ref())
            enqueue_apc(*th, UserApc{apc_routine, apc_context, iosb, 0});
    }
    if (port) {
        post_iocp_direct(port, key, apc_context, status, info);
        client().release_object(port);
    }
}

}  // namespace nt
