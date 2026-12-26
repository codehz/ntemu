// Waitable objects: events, mutants, semaphores and waits. Object state and wait
// queues live in the kernel server; these handlers validate handles and talk RPC.
#include <sched.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

#include "fs.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"

namespace nt {

template <class T>
static std::shared_ptr<T> obj_as(u64 h, ObjType t, NTSTATUS& s) {
    return ref_as<T>(h, t, s);
}

static std::shared_ptr<Object> wait_object(u64 h) {
    if (h == kCurrentProcess) return process_ref();
    if (h == kCurrentThread) return thread_ref();
    return handles().get(h);
}

static NTSTATUS wait_handles(const u64* hs, u32 count, bool all, const u64* timeout_ptr) {
    std::vector<u64> ids;
    ids.reserve(count);
    for (u32 i = 0; i < count; ++i) {
        auto o = wait_object(hs[i]);
        if (!o) return st::INVALID_HANDLE;
        if (!o->waitable()) return st::UNSUCCESSFUL;
        if (!o->server_obj) return st::UNSUCCESSFUL;
        ids.push_back(o->server_obj);
    }
    bool has_timeout = timeout_ptr != nullptr;
    i64 raw = has_timeout ? *reinterpret_cast<const i64*>(timeout_ptr) : 0;
    return client().wait(ids, all, has_timeout, raw);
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
    std::u16string path;
    NTSTATUS ps = object_path(attrs, path);
    if (!nt::ok(ps)) return ps;
    auto ni = client().create_event(path, type == 0, initial, (handle_attributes(attrs) & OBJ_OPENIF) != 0);
    if (!nt::ok(ni.status)) return ni.status;
    auto ev = std::make_shared<Event>(type == 0, initial);
    ev->server_obj = ni.objid;
    u64 h = handles().insert(ev, access, handle_attributes(attrs));
    *gp<u64>(handle_out) = h;
    LOG_TRACE("[sync] event %llx server %llx manual=%d initial=%d", (unsigned long long)h,
              (unsigned long long)ni.objid, type == 0, initial);
    return ni.status;
}

NTSYS(NtOpenEvent) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto ni = client().lookup_name(path);
    if (!nt::ok(ni.status)) return ni.status;
    if (ni.kind != static_cast<u32>(ObjType::Event)) {
        client().release_object(ni.objid);
        return st::OBJECT_TYPE_MISMATCH;
    }
    auto ev = std::make_shared<Event>(false, false);
    ev->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(ev, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtSetEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    bool prev = false;
    NTSTATUS rs = client().set_event(ev->server_obj, &prev);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return rs;
}

NTSYS(NtResetEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    bool prev = false;
    NTSTATUS rs = client().clear_event(ev->server_obj, &prev);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return rs;
}

// Windows 11 ntdll's real syscall; takes only the event handle.
NTSYS(NtClearEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    return client().clear_event(ev->server_obj, nullptr);
}

NTSYS(NtPulseEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    bool prev = false;
    NTSTATUS rs = client().pulse_event(ev->server_obj, &prev);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return rs;
}

NTSYS(NtQueryEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 8) return st::INFO_LENGTH_MISMATCH;
    bool manual = false, state = false;
    NTSTATUS rs = client().query_event(ev->server_obj, manual, state);
    if (!nt::ok(rs)) return rs;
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
    std::u16string path;
    NTSTATUS ps = object_path(attrs, path);
    if (!nt::ok(ps)) return ps;
    auto ni = client().create_mutant(path, initial, (handle_attributes(attrs) & OBJ_OPENIF) != 0);
    if (!nt::ok(ni.status)) return ni.status;
    auto m = std::make_shared<Mutant>(false);
    m->server_obj = ni.objid;
    *gp<u64>(handle_out) = handles().insert(m, access, handle_attributes(attrs));
    return ni.status;
}

NTSYS(NtOpenMutant) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto ni = client().lookup_name(path);
    if (!nt::ok(ni.status)) return ni.status;
    if (ni.kind != static_cast<u32>(ObjType::Mutant)) {
        client().release_object(ni.objid);
        return st::OBJECT_TYPE_MISMATCH;
    }
    auto m = std::make_shared<Mutant>(false);
    m->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(m, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtReleaseMutant) {
    NTSTATUS s;
    auto m = obj_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    u32 prev = 0;
    NTSTATUS rs = client().release_mutant(m->server_obj, &prev);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev;
    return rs;
}

NTSYS(NtQueryMutant) {
    NTSTATUS s;
    auto m = obj_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 16) return st::INFO_LENGTH_MISMATCH;
    u32 recursion = 0;
    NTSTATUS rs = client().query_mutant(m->server_obj, recursion);
    if (!nt::ok(rs)) return rs;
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
    std::u16string path;
    NTSTATUS ps = object_path(attrs, path);
    if (!nt::ok(ps)) return ps;
    auto ni = client().create_semaphore(path, initial, maximum, (handle_attributes(attrs) & OBJ_OPENIF) != 0);
    if (!nt::ok(ni.status)) return ni.status;
    auto sem = std::make_shared<Semaphore>(initial, maximum);
    sem->server_obj = ni.objid;
    *gp<u64>(handle_out) = handles().insert(sem, access, handle_attributes(attrs));
    return ni.status;
}

NTSYS(NtOpenSemaphore) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto ni = client().lookup_name(path);
    if (!nt::ok(ni.status)) return ni.status;
    if (ni.kind != static_cast<u32>(ObjType::Semaphore)) {
        client().release_object(ni.objid);
        return st::OBJECT_TYPE_MISMATCH;
    }
    auto sem = std::make_shared<Semaphore>(0, 0);
    sem->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(sem, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtReleaseSemaphore) {
    NTSTATUS s;
    auto sem = obj_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    i32 count = static_cast<i32>(c.arg32(1));
    i32 prev = 0;
    NTSTATUS rs = client().release_semaphore(sem->server_obj, count, &prev);
    if (nt::ok(rs) && c.arg(2)) *gp<i32>(c.arg(2)) = prev;
    return rs;
}

NTSYS(NtQuerySemaphore) {
    NTSTATUS s;
    auto sem = obj_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 12) return st::INFO_LENGTH_MISMATCH;
    i32 count = 0, maximum = 0;
    NTSTATUS rs = client().query_semaphore(sem->server_obj, count, maximum);
    if (!nt::ok(rs)) return rs;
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
    auto sig = wait_object(c.arg(0));
    if (!sig) return st::INVALID_HANDLE;
    if (!sig->waitable() || !sig->server_obj) return st::UNSUCCESSFUL;
    NTSTATUS ss = st::UNSUCCESSFUL;
    switch (sig->type) {
        case ObjType::Event: ss = client().set_event(sig->server_obj); break;
        case ObjType::Mutant: ss = client().release_mutant(sig->server_obj); break;
        case ObjType::Semaphore: ss = client().release_semaphore(sig->server_obj, 1); break;
        default: break;
    }
    if (!nt::ok(ss)) return ss;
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
