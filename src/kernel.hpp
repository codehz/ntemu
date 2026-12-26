// The kernel boundary: state that belongs to the NT kernel rather than to one Windows
// process. Process/thread identities and their registry, the named object namespace,
// per-process handle tables and waitable-object wait queues live here.
//
// Today this runs in-process. A wineserver-style server can implement the same
// operations over a socket without changing the trap, VM, image or boot layers, which
// stay client-side and per-process by nature.
#pragma once
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

#include "object.hpp"

namespace nt {

class Kernel {
public:
    static Kernel& get();
    Kernel(const Kernel&) = delete;
    Kernel& operator=(const Kernel&) = delete;

    // Process/thread identity and registry. IDs are allocated on the kernel side so a
    // server can assign client IDs without the client deriving them from host PIDs.
    std::shared_ptr<Process> create_process(u64 parent_pid = 0);
    std::shared_ptr<Thread> create_thread(const std::shared_ptr<Process>& proc);
    std::shared_ptr<Process> find_process(u64 pid);
    std::shared_ptr<Thread> find_thread(u64 pid, u64 tid);
    // Marks a thread exited, wakes its waiters, and reports whether it was the last live
    // thread of its process.
    bool terminate_thread(const std::shared_ptr<Thread>& th, u32 status);

    // Named object namespace (\BaseNamedObjects, \KnownDlls, ...).
    Namespace& ns() { return ns_; }

    // Waitable-object state and wait queues are guarded by wait_mutex().
    std::mutex& wait_mutex();
    // Wakes threads queued on obj. Caller holds wait_mutex().
    void wake_locked(Object& obj);
    // Sets obj's signaled state and wakes its waiters.
    void signal(Object& obj, bool on = true);
    // Blocks until one/all objects are signaled. A deadline of time_point::max() waits
    // until notified; immediate returns STATUS_TIMEOUT without blocking.
    NTSTATUS wait_objects(const std::vector<std::shared_ptr<Object>>& objs, bool wait_all, Thread* self,
                          bool immediate, std::chrono::steady_clock::time_point deadline);

private:
    Kernel() = default;

    std::mutex reg_mu_;
    u64 next_cid_ = 0;
    std::map<u64, std::shared_ptr<Process>> processes_;
    std::map<u64, std::shared_ptr<Thread>> threads_;

    std::mutex wait_mu_;
    std::map<u64, u32> live_threads_;

    Namespace ns_;
};

Kernel& kernel();

}  // namespace nt
