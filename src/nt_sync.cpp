// Waitable objects: events, mutants, semaphores and waits.
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

#include "fs.hpp"
#include "kernel.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"

namespace nt {

using Clock = std::chrono::steady_clock;

template <class T>
static std::shared_ptr<T> obj_as(u64 h, ObjType t, NTSTATUS& s) {
    return ref_as<T>(h, t, s);
}

static Clock::time_point deadline_from(const u64* timeout_ptr) {
    if (!timeout_ptr) return Clock::time_point::max();
    i64 rel = *reinterpret_cast<const i64*>(timeout_ptr);
    if (rel >= 0) return Clock::time_point::max();  // absolute times are not relevant here
    u64 ns = static_cast<u64>(-rel) * 100;
    auto d = Clock::duration(ns);
    if (d > std::chrono::hours(24)) d = std::chrono::hours(24);
    return Clock::now() + d;
}

static std::shared_ptr<Object> wait_object(u64 h) {
    if (h == kCurrentProcess) return process_ref();
    if (h == kCurrentThread) return thread_ref();
    return handles().get(h);
}

static NTSTATUS wait_handles(const u64* hs, u32 count, bool all, const u64* timeout_ptr) {
    std::vector<std::shared_ptr<Object>> objs;
    objs.reserve(count);
    for (u32 i = 0; i < count; ++i) {
        auto o = wait_object(hs[i]);
        if (!o) return st::INVALID_HANDLE;
        if (!o->waitable()) return st::UNSUCCESSFUL;
        objs.push_back(std::move(o));
    }
    bool immediate = timeout_ptr && *reinterpret_cast<const i64*>(timeout_ptr) == 0;
    return kernel().wait_objects(objs, all, t_self, immediate, deadline_from(timeout_ptr));
}

static NTSTATUS wait_single(u64 handle, const u64* timeout_ptr) {
    return wait_handles(&handle, 1, false, timeout_ptr);
}

// ---- events --------------------------------------------------------------------------------

NTSYS(NtCreateEvent) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u32 type = c.arg32(3);  // 0 notification (manual), 1 synchronization
    bool initial = c.flag(4);
    if (!handle_out) return st::ACCESS_VIOLATION;
    auto ev = std::make_shared<Event>(type == 0, initial);
    u64 h = handles().insert(ev, access, handle_attributes(attrs));
    *gp<u64>(handle_out) = h;
    LOG_TRACE("[sync] event %llx manual=%d initial=%d", (unsigned long long)h, type == 0, initial);
    return st::SUCCESS;
}

NTSYS(NtOpenEvent) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto o = kernel().ns().lookup(path);
    if (!o) return st::OBJECT_NAME_NOT_FOUND;
    if (o->type != ObjType::Event) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtSetEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    bool prev;
    {
        std::lock_guard lk(kernel().wait_mutex());
        prev = ev->state;
        ev->state = true;
        kernel().wake_locked(*ev);
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return st::SUCCESS;
}

NTSYS(NtResetEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    bool prev;
    {
        std::lock_guard lk(kernel().wait_mutex());
        prev = ev->state;
        ev->state = false;
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return st::SUCCESS;
}

NTSYS(NtClearEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    std::lock_guard lk(kernel().wait_mutex());
    ev->state = false;
    return st::SUCCESS;
}

NTSYS(NtPulseEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    bool prev;
    {
        std::lock_guard lk(kernel().wait_mutex());
        prev = ev->state;
        ev->state = true;
        kernel().wake_locked(*ev);
        ev->state = false;
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return st::SUCCESS;
}

NTSYS(NtQueryEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 8) return st::INFO_LENGTH_MISMATCH;
    bool manual, state;
    {
        std::lock_guard lk(kernel().wait_mutex());
        manual = ev->manual;
        state = ev->state;
    }
    *gp<u32>(c.arg(2)) = manual ? 0 : 1;
    *gp<u32>(c.arg(2) + 4) = state ? 1 : 0;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 8;
    return st::SUCCESS;
}

// ---- mutants -------------------------------------------------------------------------------

NTSYS(NtCreateMutant) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    bool initial = c.flag(3);
    auto m = std::make_shared<Mutant>(false);
    if (initial) {
        m->owner = t_self ? t_self->tid : 0;
        m->recursion = 1;
    }
    *gp<u64>(handle_out) = handles().insert(m, access, handle_attributes(attrs));
    return st::SUCCESS;
}

NTSYS(NtOpenMutant) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto o = kernel().ns().lookup(path);
    if (!o) return st::OBJECT_NAME_NOT_FOUND;
    if (o->type != ObjType::Mutant) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtReleaseMutant) {
    NTSTATUS s;
    auto m = obj_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    u64 tid = t_self ? t_self->tid : 0;
    u32 before;
    {
        std::lock_guard lk(kernel().wait_mutex());
        if (m->owner != tid) return st::MUTANT_NOT_OWNED;
        before = m->recursion;
        if (--m->recursion == 0) {
            m->owner = 0;
            kernel().wake_locked(*m);
        }
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = before;
    return st::SUCCESS;
}

NTSYS(NtQueryMutant) {
    NTSTATUS s;
    auto m = obj_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 16) return st::INFO_LENGTH_MISMATCH;
    u32 recursion;
    {
        std::lock_guard lk(kernel().wait_mutex());
        recursion = m->recursion;
    }
    *gp<u32>(c.arg(2)) = recursion > 0 ? 1 : 0;
    *gp<u32>(c.arg(2) + 4) = recursion;
    *gp<u64>(c.arg(2) + 8) = 0;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 16;
    return st::SUCCESS;
}

// ---- semaphores ----------------------------------------------------------------------------

NTSYS(NtCreateSemaphore) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    i32 initial = static_cast<i32>(c.arg32(3));
    i32 maximum = static_cast<i32>(c.arg32(4));
    if (initial > maximum) return st::INVALID_PARAMETER;
    auto sem = std::make_shared<Semaphore>(initial, maximum);
    *gp<u64>(handle_out) = handles().insert(sem, access, handle_attributes(attrs));
    return st::SUCCESS;
}

NTSYS(NtOpenSemaphore) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto o = kernel().ns().lookup(path);
    if (!o) return st::OBJECT_NAME_NOT_FOUND;
    if (o->type != ObjType::Semaphore) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtReleaseSemaphore) {
    NTSTATUS s;
    auto sem = obj_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    i32 count = static_cast<i32>(c.arg32(1));
    std::lock_guard lk(kernel().wait_mutex());
    if (count <= 0 || sem->count + count > sem->maximum) return st::SEMAPHORE_LIMIT_EXCEEDED;
    if (c.arg(2)) *gp<i32>(c.arg(2)) = sem->count;
    sem->count += count;
    kernel().wake_locked(*sem);
    return st::SUCCESS;
}

NTSYS(NtQuerySemaphore) {
    NTSTATUS s;
    auto sem = obj_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 12) return st::INFO_LENGTH_MISMATCH;
    i32 count, maximum;
    {
        std::lock_guard lk(kernel().wait_mutex());
        count = sem->count;
        maximum = sem->maximum;
    }
    *gp<u32>(c.arg(2)) = static_cast<u32>(count);
    *gp<u32>(c.arg(2) + 4) = static_cast<u32>(maximum);
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 12;
    return st::SUCCESS;
}

// ---- waits ---------------------------------------------------------------------------------

NTSYS(NtWaitForSingleObject) {
    u64 timeout_ptr = c.arg(2);
    return wait_single(c.arg(0), timeout_ptr ? gp<u64>(timeout_ptr) : nullptr);
}

NTSYS(NtWaitForMultipleObjects) {
    u32 count = c.arg32(0);
    u64 handles_ptr = c.arg(1);
    u32 wait_type = c.arg32(2);
    bool all = wait_type == 0;  // WAIT_TYPE: WaitAll = 0, WaitAny = 1
    u64 timeout_ptr = c.arg(4);
    if (count == 0 || count > 64) return st::INVALID_PARAMETER;
    u64 hs[64];
    std::memcpy(hs, gp<void>(handles_ptr), count * 8);
    return wait_handles(hs, count, all, timeout_ptr ? gp<u64>(timeout_ptr) : nullptr);
}

// NtSignalAndWaitForSingleObject(SignalHandle, WaitHandle, Alertable, Timeout)
NTSYS(NtSignalAndWaitForSingleObject) {
    auto o = wait_object(c.arg(0));
    if (!o) return st::INVALID_HANDLE;
    if (o->waitable()) kernel().signal(*o, true);
    u64 timeout_ptr = c.arg(3);
    return wait_single(c.arg(1), timeout_ptr ? gp<u64>(timeout_ptr) : nullptr);
}

NTSYS(NtDelayExecution) {
    bool alertable = c.flag(0);
    (void)alertable;
    u64 interval_ptr = c.arg(1);
    if (!interval_ptr) return st::SUCCESS;
    i64 interval = *gp<i64>(interval_ptr);
    if (interval >= 0) return st::SUCCESS;
    u64 ns = static_cast<u64>(-interval) * 100;
    if (ns > 86400ull * 1000000000ull) ns = 86400ull * 1000000000ull;
    std::this_thread::sleep_for(std::chrono::nanoseconds(ns));
    return st::SUCCESS;
}

NTSYS(NtYieldExecution) {
    sched_yield();
    return st::NO_YIELD_PERFORMED;
}

NTSYS(NtAlertThread) { return st::SUCCESS; }
NTSYS(NtAlertResumeThread) { return st::SUCCESS; }
NTSYS(NtTestAlert) { return st::SUCCESS; }

}  // namespace nt
