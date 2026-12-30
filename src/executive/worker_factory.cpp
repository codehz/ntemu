#include "worker_factory.hpp"

#include <algorithm>
#include <cerrno>
#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
WorkerFactoryInfo WorkerFactory::snapshot() const {
    WorkerFactoryInfo info{};
    info.idle = idle;
    info.may_create = !waiting;
    info.creating = pending != 0;
    info.inserted = releases != 0;
    info.shutdown = shutdown;
    info.bindings = bindings;
    info.minimum = minimum;
    info.maximum = maximum;
    info.pending = pending;
    info.waiting = waiting;
    info.total = total;
    info.releases = releases;
    info.routine = routine;
    info.parameter = parameter;
    info.pid = process().pid;
    info.reserve = reserve;
    info.commit = commit;
    info.last_status = last_status;
    return info;
}

WorkerFactory::~WorkerFactory() {
    if (listener.joinable()) {
        ntsync::event_set(sync_fd);
        listener.join();
    }
}

void WorkerFactory::listen() {
    int fds[] = {sync_fd, port->sync_fd};
    u32 index = 0;
    int r;
    do {
        r = ntsync::wait_any(ntsync_device_fd(), fds, 2, 1, UINT64_MAX, &index);
    } while (r == -EINTR);
    if (r || !index) return;
    if (ok(client().attach_factory(process().pid, process().auth))) {
        std::unique_lock lk(mu);
        grow(lk, 1);
    }
    client().disconnect();
}

NTSTATUS WorkerFactory::grow(std::unique_lock<std::mutex>& lock, u32 goal) {
    if (shutdown) return st::ABANDONED;
    while (!shutdown && counted + pending < std::min(goal, maximum)) {
        ++launching;
        ++pending;
        lock.unlock();
        std::shared_ptr<Thread> th;
        NTSTATUS status = create_guest_thread(routine, parameter, 0, reserve, commit, th);
        if (ok(status)) {
            th->factory = shared_from_this();
            try {
                spawn_guest_thread(process_ref(), th);
            } catch (const std::system_error&) {
                status = st::INSUFFICIENT_RESOURCES;
                client().terminate_thread(th->server_obj, status);
                {
                    std::lock_guard lk(process().threads_mu);
                    process().local_threads.erase(th->tid);
                }
                for (u64 base : {th->stack_alloc, th->teb}) {
                    u64 size = 0;
                    AddressSpace::get().free(base, size, MEM_RELEASE);
                }
            }
            client().release_object(th->server_obj);
        }
        lock.lock();
        last_status = status;
        if (!--launching) drained.notify_all();
        if (!ok(status)) {
            --pending;
            return status;
        }
        LOG_TRACE("[factory] port=%lu launch tid=%lu counted=%u total=%u pending=%u waiting=%u",
                  port->server_obj, th->tid, counted, total, pending, waiting);
    }
    return shutdown ? st::ABANDONED : st::SUCCESS;
}

void WorkerFactory::stop(u32* refs) {
    std::unique_lock lk(mu);
    shutdown = true;
    minimum = maximum = 0;
    ntsync::event_set(sync_fd);
    drained.wait(lk, [&] { return !launching; });
    if (refs) {
        // TpReleasePool owns the guest SRW lock. Transfer outstanding starts
        // exactly once, including those which will bypass Ready altogether.
        std::atomic_ref(*refs).fetch_add(pending);
        pending = 0;
    }
}

void close_worker_factory(Object& obj) {
    static_cast<WorkerFactory&>(obj).stop(nullptr);
}

void worker_exit(Thread& th) {
    auto f = std::move(th.factory);
    if (!f) return;
    std::lock_guard lk(f->mu);
    if (th.worker_ready) {
        --f->total;
        if (th.worker_counted) --f->counted;
    } else if (f->pending) {
        --f->pending;
    }
}
}  // namespace nt
