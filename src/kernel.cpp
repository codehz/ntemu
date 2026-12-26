#include "kernel.hpp"

#include <unistd.h>

#include <algorithm>

#include "syscall.hpp"

namespace nt {

using Clock = std::chrono::steady_clock;

Kernel& Kernel::get() {
    static Kernel k;
    return k;
}

Kernel& kernel() { return Kernel::get(); }

// The client process's handle table. Each Windows process owns its handles; the
// thread-local process identity selects the right table once a client can host several.
HandleTable& handles() { return process().handles; }

std::shared_ptr<Process> Kernel::create_process(u64 parent_pid) {
    auto p = std::make_shared<Process>();
    std::lock_guard lk(reg_mu_);
    if (!next_cid_) next_cid_ = static_cast<u64>(getpid()) * 8;
    p->pid = next_cid_;
    next_cid_ += 4;
    p->parent_pid = parent_pid;
    processes_[p->pid] = p;
    return p;
}

std::shared_ptr<Thread> Kernel::create_thread(const std::shared_ptr<Process>& proc) {
    auto t = std::make_shared<Thread>();
    {
        std::lock_guard lk(reg_mu_);
        if (!next_cid_) next_cid_ = static_cast<u64>(getpid()) * 8;
        t->tid = next_cid_;
        next_cid_ += 4;
        t->pid = proc->pid;
        threads_[t->tid] = t;
    }
    std::lock_guard lk(wait_mu_);
    ++live_threads_[proc->pid];
    return t;
}

std::shared_ptr<Process> Kernel::find_process(u64 pid) {
    std::lock_guard lk(reg_mu_);
    auto it = processes_.find(pid);
    return it == processes_.end() ? nullptr : it->second;
}

std::shared_ptr<Thread> Kernel::find_thread(u64 pid, u64 tid) {
    std::lock_guard lk(reg_mu_);
    auto it = threads_.find(tid);
    if (it == threads_.end() || it->second->pid != pid) return nullptr;
    return it->second;
}

bool Kernel::terminate_thread(const std::shared_ptr<Thread>& th, u32 status) {
    std::lock_guard lk(wait_mu_);
    if (!th->exited) {
        th->exited = true;
        th->exit_status = status;
        wake_locked(*th);
        auto it = live_threads_.find(th->pid);
        if (it != live_threads_.end() && it->second > 0) --it->second;
    }
    auto it = live_threads_.find(th->pid);
    return it == live_threads_.end() || it->second == 0;
}

std::mutex& Kernel::wait_mutex() { return wait_mu_; }

void Kernel::wake_locked(Object& obj) {
    for (Waiter* w : obj.waiters) {
        w->notified = true;
        w->cv.notify_one();
    }
}

void Kernel::signal(Object& obj, bool on) {
    std::lock_guard lk(wait_mu_);
    obj.set_signaled(on);
    wake_locked(obj);
}

// A blocked thread parks its own Waiter on every object it waits on. Signaled objects
// notify only their own waiters, and the waiter re-checks the object state under the
// wait lock before completing; no polling and no global wake-up of unrelated waiters.
NTSTATUS Kernel::wait_objects(const std::vector<std::shared_ptr<Object>>& objs, bool wait_all, Thread* self,
                              bool immediate, Clock::time_point deadline) {
    std::unique_lock lk(wait_mu_);
    Waiter waiter;
    auto check = [&](NTSTATUS& result) -> bool {
        bool any = false, all = true;
        for (auto& o : objs) {
            bool sig = o->waitable() && o->signaled(self);
            any |= sig;
            all &= sig;
        }
        if (wait_all) {
            if (!all) return false;
            for (auto& o : objs) o->consume(self);
            result = st::SUCCESS;
            return true;
        }
        if (!any) return false;
        for (u32 i = 0; i < objs.size(); ++i) {
            if (!objs[i]->waitable() || !objs[i]->signaled(self)) continue;
            objs[i]->consume(self);
            result = i;  // STATUS_WAIT_0 + index
            return true;
        }
        return false;
    };
    for (;;) {
        NTSTATUS result = st::TIMEOUT;
        if (check(result)) return result;
        if (immediate || objs.empty()) return st::TIMEOUT;
        for (auto& o : objs) o->waiters.push_back(&waiter);
        bool woken = true;
        if (deadline == Clock::time_point::max()) {
            waiter.cv.wait(lk, [&] { return waiter.notified; });
        } else {
            woken = waiter.cv.wait_until(lk, deadline, [&] { return waiter.notified; });
        }
        for (auto& o : objs) {
            auto& ws = o->waiters;
            ws.erase(std::remove(ws.begin(), ws.end(), &waiter), ws.end());
        }
        waiter.notified = false;
        if (!woken) {
            if (check(result)) return result;
            if (Clock::now() >= deadline) return st::TIMEOUT;
        }
    }
}

}  // namespace nt
