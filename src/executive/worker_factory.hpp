#pragma once
#include <array>
#include <chrono>
#include <thread>
#include "object.hpp"

namespace nt {
struct WorkerFactoryInfo {
    i64 timeout, retry, idle;
    u8 paused, timer, queued, may_create, creating, inserted, shutdown, pad;
    u32 bindings, minimum, maximum, pending, waiting, total, releases;
    i64 wait_goal;
    u64 routine, parameter, pid, reserve, commit;
    NTSTATUS last_status;
};
static_assert(sizeof(WorkerFactoryInfo) == 120);

struct WorkerFactory : Object, std::enable_shared_from_this<WorkerFactory> {
    WorkerFactory() : Object(ObjType::WorkerFactory) {}
    ~WorkerFactory() override;
    std::mutex mu;
    std::condition_variable drained;
    std::shared_ptr<Object> port;
    std::shared_ptr<WorkerManager> manager;
    // watch is only accessed by the manager. Dirty transitions are under mu.
    int watch = -1;
    bool dirty = false;
    u32 entering = 0;
    u64 routine, parameter, reserve, commit;
    i64 idle = -670000000;
    u32 minimum = 0, maximum, soft_maximum = 0, flags = 0;
    u32 bindings = 0, waiting = 0;
    u64 cookie;
    bool release_pending = false;
    // Pending threads have not registered. Starting a host thread is a
    // shorter operation: shutdown waits for launches, never for guest Ready.
    u32 launching = 0, pending = 0, total = 0, counted = 0;
    bool shutdown = false;
    NTSTATUS last_status = st::SUCCESS;
    // Replacing the event wakes exactly the waiters using the old policy.
    std::shared_ptr<Object> policy;
    std::array<std::weak_ptr<Thread>, 4> recent;
    u32 next_recent = 0;
    using Clock = std::chrono::steady_clock;
    Clock::time_point retry_at = Clock::time_point::max();
    u32 delay_stage = 0;

    bool shared_wait() const;
    void retire(Thread& th);

    WorkerFactoryInfo snapshot() const;
    NTSTATUS grow(std::unique_lock<std::mutex>& lock, u32 goal);
    void stop(u32* refs);
    NTSTATUS monitor();
    void changed();
    void evaluate();
};
}  // namespace nt
