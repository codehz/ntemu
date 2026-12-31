// The guest's ntdll owns work queues and callback dispatch. A worker factory
// starts its supplied entry point and wakes it for releases or IOCP packets.
#include <algorithm>
#include <cerrno>
#include <chrono>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "worker_factory.hpp"

namespace nt {
NTSTATUS ipc_deferred_send(u64 port, u64 message, u32 flags);

NTSYS(NtCreateWorkerFactory) {
    if (!AddressSpace::get().writable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    if (c.arg(4) != kCurrentProcess) return st::NOT_SUPPORTED;
    NTSTATUS s;
    auto port = ref_as<Object>(c.arg(3), ObjType::IoCompletion, s);
    if (!port) return s;
    auto f = std::make_shared<WorkerFactory>();
    f->sync_fd = ntsync::create_event(ntsync_device_fd(), true, false);
    if (f->sync_fd < 0) return st::INSUFFICIENT_RESOURCES;
    f->port = port;
    f->routine = c.arg(5);
    f->parameter = c.arg(6);
    f->maximum = c.arg32(7) ? c.arg32(7) : 500;
    f->reserve = c.arg(8);
    f->commit = c.arg(9);
    static std::atomic<u64> next_cookie{1};
    f->cookie = next_cookie.fetch_add(1, std::memory_order_relaxed);
    // Retain the server object even if the original guest IOCP handle closes.
    s = client().acquire_object(port->server_obj);
    if (!ok(s)) return s;
    s = f->monitor();
    if (!ok(s)) {
        client().release_object(port->server_obj);
        return s;
    }
    *gp<u64>(c.arg(0)) = handles().insert(f, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtSetInformationWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<WorkerFactory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    u32 cls = c.arg32(1), size = cls == 10 ? 16 : cls == 2 ? 8 : 4;
    if (c.arg32(3) != size) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), size)) return st::ACCESS_VIOLATION;
    std::unique_lock lk(f->mu);
    if (f->shutdown) return st::ABANDONED;
    u32 value = *gp<u32>(c.arg(2));
    switch (cls) {
        case 2:
            if (*gp<i64>(c.arg(2)) >= 0) return st::INVALID_PARAMETER;
            f->idle = *gp<i64>(c.arg(2));
            break;
        case 3: {
            i64 next = static_cast<i64>(f->bindings) + static_cast<i32>(value);
            f->bindings = std::clamp<i64>(next, 0, UINT32_MAX);
            break;
        }
        case 4:
            f->maximum = std::max(value, f->maximum);
            f->minimum = value;
            if (f->soft_maximum) f->soft_maximum = std::max(value, f->soft_maximum);
            if (value > f->counted + f->pending) return f->grow(lk, value);
            break;
        case 5:
            if (!value) return st::INVALID_PARAMETER;
            f->minimum = std::min(value, f->minimum);
            f->maximum = value;
            break;
        case 8:
            lk.unlock();
            return client().set_completion_concurrency(f->port->server_obj, value);
        case 9: {
            // An independent callback remains live without occupying a
            // normal thread goal. Restore its credit only on reassociation.
            if (value > 3) return st::INVALID_PARAMETER;
            if (value != 1 && (t_self->factory != f || !t_self->worker_ready)) return st::UNSUCCESSFUL;
            if (!value) {
                if (t_self->worker_counted) return st::UNSUCCESSFUL;
                t_self->worker_counted = true;
                ++f->counted;
                break;
            }
            if (value >= 2) {
                if (!t_self->worker_counted) return st::UNSUCCESSFUL;
                if (value == 3) {
                    f->retire(*t_self);
                } else {
                    t_self->worker_counted = false;
                    --f->counted;
                }
                if (f->counted) break;
            }
            if (f->counted >= f->maximum) return 0xc0000129; // STATUS_TOO_MANY_THREADS
            if (f->pending) break;
            return f->grow(lk, f->counted + 1);
        }
        case 10: { // WorkerFactoryStackInformation, applied on subsequent growth
            struct Stack { u64 reserve, commit; } stack;
            std::memcpy(&stack, gp<void>(c.arg(2)), sizeof(stack));
            f->reserve = stack.reserve;
            f->commit = stack.commit;
            break;
        }
        case 13: f->flags = value; break;
        case 14: f->soft_maximum = value; break;
        default: return st::INVALID_INFO_CLASS;
    }
    if ((cls == 2 || cls == 5 || cls == 4) && f->policy) {
        ntsync::event_set(f->policy->sync_fd);
        f->policy.reset();
    }
    if (f->soft_maximum) f->soft_maximum = std::clamp(f->soft_maximum, f->minimum, f->maximum);
    f->changed();
    return st::SUCCESS;
}

NTSYS(NtQueryInformationWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<WorkerFactory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    if (c.arg32(1) != 7) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != sizeof(WorkerFactoryInfo)) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), sizeof(WorkerFactoryInfo)) || (c.arg(4) && !vm.writable(c.arg(4), 4)))
        return st::ACCESS_VIOLATION;
    WorkerFactoryInfo info;
    {
        std::lock_guard lk(f->mu);
        info = f->snapshot();
    }
    s = client().factory_packet(f->port->server_obj, f->cookie, proto::FactoryPacket::Query, info.releases);
    if (!ok(s)) return s;
    info.inserted = info.releases != 0;
    *gp<WorkerFactoryInfo>(c.arg(2)) = info;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = sizeof(WorkerFactoryInfo);
    return st::SUCCESS;
}

NTSYS(NtReleaseWorkerFactoryWorker) {
    NTSTATUS s;
    auto f = ref_as<WorkerFactory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    std::unique_lock lk(f->mu);
    if (f->shutdown) return st::ABANDONED;
    ++f->launching; // serialize publication with shutdown's final cancellation
    lk.unlock();
    u32 outstanding;
    s = client().factory_packet(f->port->server_obj, f->cookie, proto::FactoryPacket::Release, outstanding);
    lk.lock();
    if (!--f->launching) f->drained.notify_all();
    if (ok(s)) f->release_pending = true;
    f->changed();
    return s;
}

NTSYS(NtWorkerFactoryWorkerReady) {
    NTSTATUS s;
    auto f = ref_as<WorkerFactory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    std::lock_guard lk(f->mu);
    if (f->shutdown) return st::PROCESS_IS_TERMINATING;
    if (t_self->factory != f || t_self->worker_ready || !f->pending) return st::UNSUCCESSFUL;
    --f->pending;
    ++f->total;
    ++f->counted;
    t_self->worker_ready = t_self->worker_counted = true;
    t_self->worker_entering = true;
    ++f->entering;
    return st::SUCCESS;
}

NTSYS(NtWaitForWorkViaWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<WorkerFactory>(c.arg(0), ObjType::WorkerFactory, s);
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
    int dev = ntsync_device_fd();
    using Clock = WorkerFactory::Clock;
    auto since = Clock::now();
    int stop = prepare_stop_wait();
    if (stop < 0) return st::INSUFFICIENT_RESOURCES;
    for (;;) {
        std::unique_lock lk(f->mu);
        if (f->shutdown) return st::ABANDONED;
        if (t_self->factory == f && t_self->worker_entering) {
            t_self->worker_entering = false;
            --f->entering;
        }
        if (t_self->factory == f && f->counted > f->maximum) {
            f->retire(*t_self);
            return st::TIMEOUT;
        }
        if (!f->policy) {
            auto policy = std::make_shared<Object>(ObjType::Event);
            policy->sync_fd = ntsync::create_event(dev, true, false);
            if (policy->sync_fd < 0) return st::INSUFFICIENT_RESOURCES;
            f->policy = std::move(policy);
        }
        auto policy = f->policy;
        int fds[] = {f->sync_fd, f->port->sync_fd, policy->sync_fd};
        u64 deadline = UINT64_MAX;
        if (t_self->factory == f && f->counted > f->minimum) {
            u64 start = std::chrono::duration_cast<std::chrono::nanoseconds>(since.time_since_epoch()).count();
            u64 ticks = 0 - static_cast<u64>(f->idle);
            if (ticks <= (INT64_MAX - start) / 100) deadline = start + ticks * 100;
        }
        f->changed();
        ++f->waiting;
        lk.unlock();
        // Try first even if the shared event is reset: our last dispatch
        // may itself own the final concurrency slot.
        s = client().remove_completion(f->port->server_obj, gp<CompletionPacket>(c.arg(1)), limit, count);
        if (s != st::TIMEOUT) {
            lk.lock();
            --f->waiting;
            if (s == st::SUCCESS) {
                auto self = thread_ref();
                for (auto& old : f->recent) if (old.lock() == self) old.reset();
                f->recent[f->next_recent++ % f->recent.size()] = self;
            }
            if (!f->waiting) f->changed();
            return s;
        }
        u32 index = 0;
        int r;
        do {
            r = ntsync::wait_any(dev, fds, 3, t_self->tid, deadline, &index, stop);
        } while (r == -EINTR && !thread_terminating());
        lk.lock();
        --f->waiting;
        if (thread_terminating() || index == 3) return st::THREAD_IS_TERMINATING;
        if (r == -ETIMEDOUT) {
            if (!f->shutdown && policy == f->policy && f->counted > f->minimum) {
                f->retire(*t_self);
                return st::TIMEOUT;
            }
            since = Clock::now();
            continue;
        }
        if (r < 0) return st::UNSUCCESSFUL;
    }
}

NTSYS(NtShutdownWorkerFactory) {
    NTSTATUS s;
    auto f = ref_as<WorkerFactory>(c.arg(0), ObjType::WorkerFactory, s);
    if (!f) return s;
    if (!AddressSpace::get().writable(c.arg(1), 4)) return st::ACCESS_VIOLATION;
    f->stop(gp<u32>(c.arg(1)));
    return st::SUCCESS;
}
}  // namespace nt
