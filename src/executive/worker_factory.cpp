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
    info.queued = retry_at != Clock::time_point::max();
    info.may_create = !waiting;
    info.creating = pending != 0;
    info.shutdown = shutdown;
    info.bindings = bindings;
    info.minimum = minimum;
    info.maximum = maximum;
    info.pending = pending;
    info.waiting = waiting;
    info.total = total;
    info.routine = routine;
    info.parameter = parameter;
    info.pid = process().pid;
    info.reserve = reserve;
    info.commit = commit;
    info.last_status = last_status;
    return info;
}

NTSTATUS WorkerFactory::grow(std::unique_lock<std::mutex>& lock, u32 goal) {
    if (shutdown) return st::ABANDONED;
    u32 budget = goal > counted + pending ? goal - counted - pending : 0;
    while (budget-- && !shutdown && counted + pending < std::min(goal, maximum)) {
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
        if (ok(status)) changed();
        if (!ok(status)) {
            --pending;
            if (status == st::INSUFFICIENT_RESOURCES || status == st::NO_MEMORY) {
                retry_at = Clock::now() + std::chrono::seconds(10);
                changed();
            }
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
    changed();
    minimum = maximum = 0;
    ntsync::event_set(sync_fd);
    drained.wait(lk, [&] { return !launching; });
    if (refs) {
        // TpReleasePool owns the guest SRW lock. Transfer outstanding starts
        // exactly once, including those which will bypass Ready altogether.
        std::atomic_ref(*refs).fetch_add(pending);
        pending = 0;
    }
    lk.unlock();
    u32 ignored;
    client().factory_packet(port->server_obj, cookie, proto::FactoryPacket::Cancel, ignored);
}

void close_worker_factory(Object& obj) {
    auto& factory = static_cast<WorkerFactory&>(obj);
    factory.stop(nullptr);
    client().release_object(factory.port->server_obj);
}

void WorkerFactory::retire(Thread& th) {
    if (th.worker_entering) --entering;
    if (th.worker_ready) {
        --total;
        if (th.worker_counted) --counted;
    } else if (pending) {
        --pending;
        if (!shutdown) retry_at = Clock::now() + std::chrono::seconds(10);
    }
    th.factory.reset();
    changed();
}

void worker_exit(Thread& th) {
    auto f = th.factory;
    if (!f) return;
    std::lock_guard lk(f->mu);
    f->retire(th);
}
}  // namespace nt
