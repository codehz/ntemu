// The guest's ntdll owns work queues and callback dispatch. A worker factory
// starts its supplied entry point and wakes it for releases or IOCP packets.
#include <algorithm>
#include <cerrno>
#include <thread>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
NTSTATUS ipc_deferred_send(u64 port, u64 message, u32 flags);
namespace {
struct FactoryInfo {
    i64 timeout, retry, idle;
    u8 paused, timer, queued, may_create, creating, inserted, shutdown, pad;
    u32 bindings, minimum, maximum, pending, waiting, total, releases;
    i64 wait_goal;
    u64 routine, parameter, pid, reserve, commit;
    NTSTATUS last_status;
};
static_assert(sizeof(FactoryInfo) == 120);

struct Factory : Object {
    Factory() : Object(ObjType::WorkerFactory) {}
    std::mutex mu;
    FactoryInfo info{};
    std::shared_ptr<Object> port;
    u32 flags = 0;
    u32 soft_maximum = 0;
    std::thread listener;

    ~Factory() override {
        if (listener.joinable()) {
            ntsync::event_set(sync_fd);
            listener.join();
        }
    }

    // Merely registering a wait cannot start a guest worker. ntdll creates
    // and destroys provisional pools during loader initialization. Block on
    // the real queue until the first packet, explicit release or shutdown.
    void listen() {
        int dev = ntsync_device_fd();
        int fds[] = {sync_fd, port->sync_fd};
        u32 index = 0;
        int r;
        do {
            r = ntsync::wait_any(dev, fds, 2, 1, UINT64_MAX, &index);
        } while (r == -EINTR);
        if (r || !index) return;
        std::lock_guard lk(mu);
        if (info.total || info.shutdown) return;
        info.last_status = client().attach_factory(process().pid, process().auth);
        if (ok(info.last_status)) grow(1);
        client().disconnect();
    }

    // Called with mu held. Worker threads are owned by the process, not by
    // guest-visible thread handles. A release with an idle worker reuses it.
    NTSTATUS grow(u32 goal) {
        if (info.shutdown) return st::PROCESS_IS_TERMINATING;
        goal = std::min(goal, info.maximum);
        while (info.total < goal) {
            std::shared_ptr<Thread> th;
            info.last_status = create_guest_thread(info.routine, info.parameter, 0, info.reserve, info.commit, th);
            if (!ok(info.last_status)) return info.last_status;
            client().release_object(th->server_obj);
            ++info.total;
            ++info.pending;
            spawn_guest_thread(process_ref(), th);
        }
        return st::SUCCESS;
    }
};
}  // namespace

NTSYS(NtCreateWorkerFactory) {
    if (!AddressSpace::get().writable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    if (c.arg(4) != kCurrentProcess) return st::NOT_SUPPORTED;
    NTSTATUS s;
    auto port = ref_as<Object>(c.arg(3), ObjType::IoCompletion, s);
    if (!port) return s;
    auto f = std::make_shared<Factory>();
    f->sync_fd = ntsync::create_event(ntsync_device_fd(), true, false);
    if (f->sync_fd < 0) return st::INSUFFICIENT_RESOURCES;
    f->port = port;
    f->info.routine = c.arg(5);
    f->info.parameter = c.arg(6);
    f->info.maximum = c.arg32(7) ? c.arg32(7) : 500;
    f->info.reserve = c.arg(8);
    f->info.commit = c.arg(9);
    f->info.pid = process().pid;
    f->info.may_create = 1;
    try {
        f->listener = std::thread([factory = f.get(), proc = process_ref()] {
            set_process_ref(proc);
            factory->listen();
        });
    } catch (const std::system_error&) {
        return st::INSUFFICIENT_RESOURCES;
    }
    *gp<u64>(c.arg(0)) = handles().insert(f, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtSetInformationWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<Factory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    u32 cls = c.arg32(1), size = cls == 2 ? 8 : 4;
    if (c.arg32(3) != size) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), size)) return st::ACCESS_VIOLATION;
    std::lock_guard lk(f->mu);
    u32 value = *gp<u32>(c.arg(2));
    switch (cls) {
        case 2: f->info.idle = *gp<i64>(c.arg(2)); break;
        case 3: f->info.bindings += value; break;
        case 4:
            if (value > f->info.maximum) return st::INVALID_PARAMETER;
            f->info.minimum = value;
            return f->grow(value);
        case 5:
            if (!value || value < f->info.minimum) return st::INVALID_PARAMETER;
            f->info.maximum = value;
            break;
        case 9: // WorkerFactoryAdjustThreadGoal: CallbackMayRunLong reserves a spare worker.
            if (value < 2) break; // callback finished; surplus workers return to the idle pool
            if (value != 2) return st::INVALID_PARAMETER;
            if (f->info.waiting + f->info.pending > f->info.releases) break;
            if (f->info.total >= f->info.maximum) return st::INSUFFICIENT_RESOURCES;
            return f->grow(f->info.total + 1);
        case 13: f->flags = value; break;
        case 14: f->soft_maximum = value; break;
        default: return st::INVALID_INFO_CLASS;
    }
    return st::SUCCESS;
}

NTSYS(NtQueryInformationWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<Factory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    if (c.arg32(1) != 7) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != sizeof(FactoryInfo)) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), sizeof(FactoryInfo)) || (c.arg(4) && !vm.writable(c.arg(4), 4)))
        return st::ACCESS_VIOLATION;
    std::lock_guard lk(f->mu);
    *gp<FactoryInfo>(c.arg(2)) = f->info;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = sizeof(FactoryInfo);
    return st::SUCCESS;
}

NTSYS(NtReleaseWorkerFactoryWorker) {
    NTSTATUS s;
    auto f = ref_as<Factory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    std::lock_guard lk(f->mu);
    auto& info = f->info;
    if (info.shutdown) return st::PROCESS_IS_TERMINATING;
    // Releases already promised to waiters reduce available capacity.
    // Explicit thread minimums are not limited by the soft maximum.
    u32 limit = f->soft_maximum ? std::min(info.maximum, f->soft_maximum) : info.maximum;
    if (info.waiting + info.pending <= info.releases && info.total < limit) {
        s = f->grow(info.total + 1);
        if (!ok(s)) return s;
    }
    // New workers also enter NtWaitForWorkViaWorkerFactory before dispatch.
    // Starting one must not consume the release that caused its creation.
    ++f->info.releases;
    ntsync::event_set(f->sync_fd);
    return st::SUCCESS;
}

NTSYS(NtWorkerFactoryWorkerReady) {
    NTSTATUS s;
    auto f = ref_as<Factory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    std::lock_guard lk(f->mu);
    if (f->info.pending) --f->info.pending;
    return f->info.shutdown ? st::PROCESS_IS_TERMINATING : st::SUCCESS;
}

NTSYS(NtWaitForWorkViaWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<Factory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    u32 limit = std::min(c.arg32(2), proto::kCompletionBatch);
    if (!limit) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(1), limit * sizeof(CompletionPacket)) || !vm.writable(c.arg(3), 4))
        return st::ACCESS_VIOLATION;
    u32& count = *gp<u32>(c.arg(3));
    count = 0;
    // TpCallbackSendAlpcMessageOnCompletion passes its copied message to
    // the next worker wait. Submit it before sleeping on the completion port.
    if (c.arg(4)) {
        struct Deferred { u64 message, port; u32 send_flags, flags; };
        if (!vm.readable(c.arg(4), sizeof(Deferred))) return st::ACCESS_VIOLATION;
        auto work = *gp<Deferred>(c.arg(4));
        if (work.flags & 1) {
            s = ipc_deferred_send(work.port, work.message, work.send_flags);
            if (!ok(s)) return s;
        }
    }
    int dev = ntsync_device_fd(), fds[] = {f->sync_fd, f->port->sync_fd};
    int stop = prepare_stop_wait();
    if (stop < 0) return st::INSUFFICIENT_RESOURCES;
    for (;;) {
        std::unique_lock lk(f->mu);
        if (f->info.shutdown) return st::PROCESS_IS_TERMINATING;
        if (f->info.releases) {
            if (!--f->info.releases) ntsync::event_reset(f->sync_fd);
            // ntdll scans successful batches backwards from count - 1. A
            // null-key packet tells it to dispatch its own pending work.
            *gp<CompletionPacket>(c.arg(1)) = {};
            count = 1;
            return st::SUCCESS;
        }
        ++f->info.waiting;
        lk.unlock();
        u32 index = 0;
        int r;
        do {
            r = ntsync::wait_any(dev, fds, 2, t_self->tid, UINT64_MAX, &index, stop);
        } while (r == -EINTR && !thread_terminating());
        lk.lock();
        --f->info.waiting;
        if (thread_terminating() || index == 2) return st::THREAD_IS_TERMINATING;
        if (r < 0) return st::UNSUCCESSFUL;
        if (index == 0) continue;
        s = client().remove_completion(f->port->server_obj, gp<CompletionPacket>(c.arg(1)), limit, count);
        if (s != st::TIMEOUT) return s;
    }
}

NTSYS(NtShutdownWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<Factory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    if (!AddressSpace::get().writable(c.arg(1), 4)) return st::ACCESS_VIOLATION;
    std::lock_guard lk(f->mu);
    f->info.shutdown = 1;
    // The caller's counter is shared with ntdll's pool reference count.
    // Preserve existing references and account only for workers still starting.
    std::atomic_ref(*gp<u32>(c.arg(1))).fetch_add(f->info.pending);
    ntsync::event_set(f->sync_fd);
    return st::SUCCESS;
}
}  // namespace nt
