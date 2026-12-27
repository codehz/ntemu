// Waitable objects: events, mutants, semaphores and waits. Every object is backed by a Linux
// ntsync file descriptor; state transitions go directly to the kernel and waits run on the
// session-wide /dev/ntsync device descriptor.
#include <sched.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>
#include <ctime>
#include <thread>
#include <vector>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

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

static NTSTATUS err_status(int r) {
    if (r == 0) return st::SUCCESS;
    switch (-r) {
        case EINVAL: return st::INVALID_PARAMETER;
        case EOVERFLOW: return st::SEMAPHORE_LIMIT_EXCEEDED;
        case EPERM: return st::MUTANT_NOT_OWNED;
        case EOWNERDEAD: return st::ABANDONED;
        case EBADF: return st::INVALID_HANDLE;
        case ENOMEM:
        case EMFILE:
        case ENFILE: return st::NO_MEMORY;
        case ENODEV: return st::NOT_SUPPORTED;
        default: return st::UNSUCCESSFUL;
    }
}

static constexpr u64 kMaxWaitNs = 24ull * 3600 * 1000000000ull;

// Convert an NT LARGE_INTEGER timeout (pointer may be null = infinite) to an absolute
// CLOCK_MONOTONIC nanosecond deadline. UINT64_MAX means infinite.
static u64 wait_timeout_ns(const u64* timeout_ptr, u64 limit = kMaxWaitNs) {
    if (!timeout_ptr) return UINT64_MAX;
    i64 raw = *reinterpret_cast<const i64*>(timeout_ptr);
    if (raw == 0) return 0;  // immediate poll
    u64 dur = 0;
    if (raw > 0) {  // absolute NT time (100 ns since 1601)
        i64 rem = raw - static_cast<i64>(system_time_100ns());
        if (rem <= 0) return 0;
        __int128 ns = static_cast<__int128>(rem) * 100;
        dur = ns > limit ? limit : static_cast<u64>(ns);
    } else {  // relative interval
        if (raw == INT64_MIN) {
            dur = limit;
        } else {
            __int128 ns = -static_cast<__int128>(raw) * 100;
            dur = ns > limit ? limit : static_cast<u64>(ns);
        }
    }
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    u64 now = static_cast<u64>(ts.tv_sec) * 1000000000ull + static_cast<u64>(ts.tv_nsec);
    if (dur >= INT64_MAX - now) return INT64_MAX - 1;
    return now + dur;
}

static NTSTATUS wait_handles(Call& c, const u64* hs, u32 count, bool all, bool alertable, const u64* timeout_ptr) {
    std::vector<std::shared_ptr<Object>> objs;
    std::vector<int> fds;
    objs.reserve(count);
    fds.reserve(count);
    for (u32 i = 0; i < count; ++i) {
        auto o = wait_object(hs[i]);
        if (!o) return st::INVALID_HANDLE;
        // A file's local completion event backs OVERLAPPED.hEvent == NULL.
        // Unlike server wait objects it cannot be used for a wait packet.
        if ((!is_waitable_type(o->type) && o->type != ObjType::File) || o->sync_fd < 0)
            return st::UNSUCCESSFUL;
        fds.push_back(o->sync_fd);
        objs.push_back(std::move(o));
    }
    auto self = thread_ref();
    if (!self) return st::INVALID_HANDLE;
    u32 owner = static_cast<u32>(self->tid);
    if (!owner) return st::INVALID_PARAMETER;
    int dev = ntsync_device_fd();
    if (dev < 0) return st::NOT_SUPPORTED;
    int alert = alertable ? prepare_alert_wait() : prepare_stop_wait();
    if (alert < 0) return err_status(alert);
    u64 timeout_ns = wait_timeout_ns(timeout_ptr);
    u32 index = 0;
    int r = 0;
    for (;;) {
        if (thread_terminating()) return st::THREAD_IS_TERMINATING;
        index = 0;
        r = all ? ntsync::wait_all(dev, fds.data(), count, owner, timeout_ns, &index, alert)
                : ntsync::wait_any(dev, fds.data(), count, owner, timeout_ns, &index, alert);
        if (r == -EINTR) continue;
        if (r || !alert || index != count) break;
        if (!alertable || thread_terminating()) return st::THREAD_IS_TERMINATING;
        NTSTATUS s = deliver_alert(c, st::USER_APC);
        if (s != st::SUCCESS) return s;
        // A timer APC may have been cancelled after waking the waiter.
    }
    if (r == 0) return all ? st::SUCCESS : static_cast<NTSTATUS>(index);
    if (r == -EOWNERDEAD)
        return all ? st::ABANDONED : static_cast<NTSTATUS>(st::ABANDONED + index);
    if (r == -ETIMEDOUT) return st::TIMEOUT;
    if (r == -EINVAL) return st::INVALID_PARAMETER;
    return st::UNSUCCESSFUL;
}

static NTSTATUS wait_single(Call& c, u64 handle, bool alertable, const u64* timeout_ptr) {
    return wait_handles(c, &handle, 1, false, alertable, timeout_ptr);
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
    auto ev = std::make_shared<Event>();
    NTSTATUS fs = client().get_sync_fd(ni.objid, ev->sync_fd);
    if (!nt::ok(fs)) {
        client().release_object(ni.objid);
        return fs;
    }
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
    auto ev = std::make_shared<Event>();
    NTSTATUS fs = client().get_sync_fd(ni.objid, ev->sync_fd);
    if (!nt::ok(fs)) {
        client().release_object(ni.objid);
        return fs;
    }
    ev->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(ev, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtSetEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    bool prev = false;
    int r = ntsync::event_set(ev->sync_fd, &prev);
    if (r == 0 && c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return err_status(r);
}

NTSYS(NtResetEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    bool prev = false;
    int r = ntsync::event_reset(ev->sync_fd, &prev);
    if (r == 0 && c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return err_status(r);
}

// Windows 11 ntdll's real syscall; takes only the event handle.
NTSYS(NtClearEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    return err_status(ntsync::event_reset(ev->sync_fd, nullptr));
}

NTSYS(NtPulseEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    bool prev = false;
    int r = ntsync::event_pulse(ev->sync_fd, &prev);
    if (r == 0 && c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return err_status(r);
}

NTSYS(NtQueryEvent) {
    NTSTATUS s;
    auto ev = obj_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 8) return st::INFO_LENGTH_MISMATCH;
    bool manual = false, state = false;
    int r = ntsync::event_read(ev->sync_fd, manual, state);
    if (r < 0) return err_status(r);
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
    auto m = std::make_shared<Mutant>();
    NTSTATUS fs = client().get_sync_fd(ni.objid, m->sync_fd);
    if (!nt::ok(fs)) {
        client().release_object(ni.objid);
        return fs;
    }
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
    auto m = std::make_shared<Mutant>();
    NTSTATUS fs = client().get_sync_fd(ni.objid, m->sync_fd);
    if (!nt::ok(fs)) {
        client().release_object(ni.objid);
        return fs;
    }
    m->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(m, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtReleaseMutant) {
    NTSTATUS s;
    auto m = obj_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    if (m->sync_fd < 0) return st::UNSUCCESSFUL;
    auto self = thread_ref();
    if (!self) return st::INVALID_HANDLE;
    u32 owner = static_cast<u32>(self->tid);
    if (!owner) return st::INVALID_PARAMETER;
    u32 prev = 0;
    int r = ntsync::mutex_unlock(m->sync_fd, owner, &prev);
    if (r < 0) return err_status(r);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev;
    return st::SUCCESS;
}

NTSYS(NtQueryMutant) {
    NTSTATUS s;
    auto m = obj_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    if (m->sync_fd < 0) return st::UNSUCCESSFUL;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 16) return st::INFO_LENGTH_MISMATCH;
    u32 owner = 0, count = 0;
    int r = ntsync::mutex_read(m->sync_fd, owner, count);
    if (r < 0 && r != -EOWNERDEAD) return err_status(r);
    *gp<u32>(c.arg(2)) = count > 0 ? 1 : 0;
    *gp<u32>(c.arg(2) + 4) = count;
    *gp<u64>(c.arg(2) + 8) = 0;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 16;
    return st::SUCCESS;
}

// ---- completion ports ----------------------------------------------------------------------

namespace {
NTSTATUS completion_handle(Call& c, bool create) {
    if (!AddressSpace::get().writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!ok(s)) return s;
    u32 attrs = handle_attributes(c.arg(2));
    auto ni = create ? client().create_completion(path, attrs & OBJ_OPENIF) : client().lookup_name(path);
    if (!ok(ni.status)) return ni.status;
    auto port = std::make_shared<Object>(ObjType::IoCompletion);
    s = ni.kind == static_cast<u32>(port->type) ? client().get_sync_fd(ni.objid, port->sync_fd)
                                               : st::OBJECT_TYPE_MISMATCH;
    if (!ok(s)) {
        client().release_object(ni.objid);
        return s;
    }
    port->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(port, c.arg32(1), attrs);
    return ni.status;
}

NTSTATUS remove_packets(u64 handle, CompletionPacket* packets, u32 capacity, u32& count, u64 timeout,
                        Call* alertable = nullptr) {
    HandleEntry entry;
    NTSTATUS s = handles().completion_entry(handle, entry);
    if (!ok(s)) return s;
    auto& wait = *entry.wait;
    if (timeout && !AddressSpace::get().readable(timeout, sizeof(i64))) return st::ACCESS_VIOLATION;
    // A competing consumer can drain the FIFO between notification and RPC.
    // Keep both the original object and the original deadline across retries.
    u64 deadline = wait_timeout_ns(gp<const u64>(timeout));
    int alert = alertable ? prepare_alert_wait() : prepare_stop_wait();
    if (alert < 0) return err_status(alert);
    for (;;) {
        // Serialize only the nonblocking RPC against closing this handle.
        // A stale waiter must never consume a duplicate's next packet.
        std::unique_lock guard(wait.mu);
        if (wait.closed) return st::ABANDONED;
        s = client().remove_completion(entry.obj->server_obj, packets, capacity, count);
        if (s == st::INVALID_HANDLE) return st::ABANDONED;
        if (s != st::TIMEOUT || (!deadline && !alertable)) return s;
        int dev = ntsync_device_fd();
        if (dev < 0) return st::NOT_SUPPORTED;
        if (wait.sync_fd < 0) {
            wait.sync_fd = ntsync::create_event(dev, true, false);
            if (wait.sync_fd < 0) return err_status(wait.sync_fd);
        }
        int fds[] = {wait.sync_fd, entry.obj->sync_fd};
        guard.unlock();
        u32 index = 0;
        int r;
        do {
            if (thread_terminating()) return st::THREAD_IS_TERMINATING;
            r = ntsync::wait_any(dev, fds, 2, t_self->tid, deadline, &index, alert);
        } while (r == -EINTR);
        if (r == -ETIMEDOUT) return st::TIMEOUT;
        if (r < 0) return err_status(r);
        if (index == 0) return st::ABANDONED;
        if (index == 2) {
            if (!alertable || thread_terminating()) return st::THREAD_IS_TERMINATING;
            s = deliver_alert(*alertable, st::USER_APC);
            if (s != st::SUCCESS) return s;
        }
    }
}
}  // namespace

NTSYS(NtCreateIoCompletion) { return completion_handle(c, true); }
NTSYS(NtOpenIoCompletion) { return completion_handle(c, false); }

NTSYS(NtQueryIoCompletion) {
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != sizeof(u32)) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || (c.arg(4) && !vm.writable(c.arg(4), 4))) return st::ACCESS_VIOLATION;
    NTSTATUS s;
    auto port = ref_as<Object>(c.arg(0), ObjType::IoCompletion, s);
    if (!port) return s;
    s = client().query_completion(port->server_obj, *gp<u32>(c.arg(2)));
    if (ok(s) && c.arg(4)) *gp<u32>(c.arg(4)) = sizeof(u32);
    return s;
}

NTSYS(NtSetIoCompletion) {
    NTSTATUS s;
    auto port = ref_as<Object>(c.arg(0), ObjType::IoCompletion, s);
    if (!port) return s;
    return client().post_completion(port->server_obj, {c.arg(1), c.arg(2), {c.arg32(3), c.arg(4)}});
}

NTSYS(NtRemoveIoCompletion) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(1), 8) || !vm.writable(c.arg(2), 8) || !vm.writable(c.arg(3), sizeof(IoStatusBlock)))
        return st::ACCESS_VIOLATION;
    CompletionPacket p;
    u32 count;
    NTSTATUS s = remove_packets(c.arg(0), &p, 1, count, c.arg(4));
    if (s == st::SUCCESS) {
        *gp<u64>(c.arg(1)) = p.key;
        *gp<u64>(c.arg(2)) = p.context;
        *gp<IoStatusBlock>(c.arg(3)) = p.iosb;
    }
    return s;
}

NTSYS(NtRemoveIoCompletionEx) {
    u32 capacity = std::min(c.arg32(2), proto::kCompletionBatch);
    if (!capacity) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(1), capacity * sizeof(CompletionPacket)) || !vm.writable(c.arg(3), 4))
        return st::ACCESS_VIOLATION;
    u32 count = 0;
    NTSTATUS s = remove_packets(c.arg(0), gp<CompletionPacket>(c.arg(1)), capacity, count, c.arg(4),
                                c.flag(5) ? &c : nullptr);
    *gp<u32>(c.arg(3)) = count;
    return s;
}

NTSYS(NtCreateWaitCompletionPacket) {
    if (!AddressSpace::get().writable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    auto wait = std::make_shared<Object>(ObjType::WaitCompletionPacket);
    NTSTATUS s = client().create_wait_packet(wait->server_obj);
    if (!ok(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(wait, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtAssociateWaitCompletionPacket) {
    NTSTATUS s;
    auto wait = ref_as<Object>(c.arg(0), ObjType::WaitCompletionPacket, s);
    if (!wait) return s;
    auto port = ref_as<Object>(c.arg(1), ObjType::IoCompletion, s);
    if (!port) return s;
    auto target = wait_object(c.arg(2));
    if (!target) return st::INVALID_HANDLE;
    if (c.arg(7) && !AddressSpace::get().writable(c.arg(7), 1)) return st::ACCESS_VIOLATION;
    CompletionPacket packet{c.arg(3), c.arg(4), {c.arg32(5), c.arg(6)}};
    return client().associate_wait_packet(wait->server_obj, port->server_obj, target->server_obj, packet,
                                          out_ptr<u8>(c.arg(7)));
}

NTSYS(NtCancelWaitCompletionPacket) {
    NTSTATUS s;
    auto wait = ref_as<Object>(c.arg(0), ObjType::WaitCompletionPacket, s);
    return wait ? client().cancel_wait_packet(wait->server_obj, c.flag(1)) : s;
}

namespace {
NTSTATUS timer_handle(Call& c, bool create, bool manual, u64 attrs, u32 access) {
    if (!AddressSpace::get().writable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    std::u16string path;
    auto s = object_path(attrs, path);
    if (!ok(s)) return s;
    u32 flags = handle_attributes(attrs);
    auto ni = create ? client().create_timer(path, manual, flags & OBJ_OPENIF) : client().lookup_name(path);
    if (!ok(ni.status)) return ni.status;
    auto timer = std::make_shared<Object>(ObjType::Timer);
    timer->server_obj = ni.objid;
    s = ni.kind == static_cast<u32>(ObjType::Timer) ? client().get_sync_fd(ni.objid, timer->sync_fd)
                                                   : st::OBJECT_TYPE_MISMATCH;
    if (!ok(s)) {
        client().release_object(ni.objid);
        return s;
    }
    *gp<u64>(c.arg(0)) = handles().insert(timer, access, flags);
    return ni.status;
}

NTSTATUS arm_timer(u64 handle, const TimerSettings& settings) {
    NTSTATUS s;
    auto timer = ref_as<Object>(handle, ObjType::Timer, s);
    if (!timer) return s;
    if (settings.period > INT32_MAX) return invalid_param(6);
    if (settings.previous && !AddressSpace::get().writable(settings.previous, 1)) return st::ACCESS_VIOLATION;
    int alert = settings.routine ? prepare_alert_wait(true) : -1;
    if (settings.routine && alert < 0) return err_status(alert);
    u64 due = settings.due;
    s = client().update_timer(timer->server_obj, true, wait_timeout_ns(&due, INT64_MAX), settings.period * 1000000ull,
                              out_ptr<u8>(settings.previous), settings.routine, settings.context, alert);
    return ok(s) && settings.wake ? st::TIMER_RESUME_IGNORED : s;
}
}  // namespace

NTSYS(NtCreateTimer) {
    if (c.arg32(3) > 1) return invalid_param(4);
    return timer_handle(c, true, !c.arg32(3), c.arg(2), c.arg32(1));
}

NTSYS(NtOpenTimer) { return timer_handle(c, false, false, c.arg(2), c.arg32(1)); }

NTSYS(NtSetTimer) {
    if (!AddressSpace::get().readable(c.arg(1), 8)) return st::ACCESS_VIOLATION;
    return arm_timer(c.arg(0), {*gp<i64>(c.arg(1)), c.arg(2), c.arg(3), c.flag(4), c.arg32(5), 0, c.arg(6)});
}

NTSYS(NtSetTimerEx) {
    if (c.arg32(1)) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != sizeof(TimerSettings)) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), sizeof(TimerSettings))) return st::ACCESS_VIOLATION;
    TimerSettings settings;
    std::memcpy(&settings, gp<void>(c.arg(2)), sizeof(settings));
    if (settings.period > INT32_MAX) return invalid_param(3);
    return arm_timer(c.arg(0), settings);
}

NTSYS(NtCancelTimer) {
    NTSTATUS s;
    auto timer = ref_as<Object>(c.arg(0), ObjType::Timer, s);
    if (!timer) return s;
    if (c.arg(1) && !AddressSpace::get().writable(c.arg(1), 1)) return st::ACCESS_VIOLATION;
    return client().update_timer(timer->server_obj, false, 0, 0, out_ptr<u8>(c.arg(1)));
}

NTSYS(NtQueryTimer) {
    if (c.arg32(1)) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != 16) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 16) || (c.arg(4) && !vm.writable(c.arg(4), 4))) return st::ACCESS_VIOLATION;
    NTSTATUS s;
    auto timer = ref_as<Object>(c.arg(0), ObjType::Timer, s);
    if (!timer) return s;
    i64 remaining;
    u8 state;
    s = client().query_timer(timer->server_obj, remaining, state);
    if (ok(s)) {
        std::memcpy(gp<void>(c.arg(2)), &remaining, 8);
        *gp<u8>(c.arg(2) + 8) = state;
        if (c.arg(4)) *gp<u32>(c.arg(4)) = 16;
    }
    return s;
}

NTSYS(NtCreateTimer2) {
    if (c.arg(1) || c.arg(2) || (c.arg32(3) & ~0x8000000cu)) return st::NOT_SUPPORTED;
    return timer_handle(c, true, c.arg32(3) & 0x80000000u, 0, c.arg32(4));
}

NTSYS(NtSetTimer2) {
    NTSTATUS s;
    auto timer = ref_as<Object>(c.arg(0), ObjType::Timer, s);
    if (!timer) return s;
    auto& vm = AddressSpace::get();
    if (!c.arg(1)) return invalid_param(2);
    if (!vm.readable(c.arg(1), 8) || (c.arg(2) && !vm.readable(c.arg(2), 8)) ||
        (c.arg(3) && !vm.readable(c.arg(3), 16))) return st::ACCESS_VIOLATION;
    if (c.arg(3) && (*gp<u32>(c.arg(3)) || *gp<i64>(c.arg(3) + 8) < -1)) return invalid_param(3);
    u64 period = c.arg(2) ? *gp<u64>(c.arg(2)) : 0;
    if (period > INT64_MAX / 200) return st::INVALID_PARAMETER;
    u64 deadline = wait_timeout_ns(gp<const u64>(c.arg(1)), INT64_MAX);
    return client().update_timer(timer->server_obj, true, deadline, period * 100);
}

NTSYS(NtCancelTimer2) {
    NTSTATUS s;
    auto timer = ref_as<Object>(c.arg(0), ObjType::Timer, s);
    return timer ? client().update_timer(timer->server_obj, false) : s;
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
    auto sem = std::make_shared<Semaphore>();
    NTSTATUS fs = client().get_sync_fd(ni.objid, sem->sync_fd);
    if (!nt::ok(fs)) {
        client().release_object(ni.objid);
        return fs;
    }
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
    auto sem = std::make_shared<Semaphore>();
    NTSTATUS fs = client().get_sync_fd(ni.objid, sem->sync_fd);
    if (!nt::ok(fs)) {
        client().release_object(ni.objid);
        return fs;
    }
    sem->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(sem, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtReleaseSemaphore) {
    NTSTATUS s;
    auto sem = obj_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    if (sem->sync_fd < 0) return st::UNSUCCESSFUL;
    i32 count = static_cast<i32>(c.arg32(1));
    if (count <= 0) return st::SEMAPHORE_LIMIT_EXCEEDED;
    u32 prev = 0;
    int r = ntsync::semaphore_release(sem->sync_fd, static_cast<u32>(count), &prev);
    if (r < 0) return err_status(r);
    if (c.arg(2)) *gp<i32>(c.arg(2)) = static_cast<i32>(prev);
    return st::SUCCESS;
}

NTSYS(NtQuerySemaphore) {
    NTSTATUS s;
    auto sem = obj_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    if (sem->sync_fd < 0) return st::UNSUCCESSFUL;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 8) return st::INFO_LENGTH_MISMATCH;
    u32 count = 0, maximum = 0;
    int r = ntsync::semaphore_read(sem->sync_fd, count, maximum);
    if (r < 0) return err_status(r);
    *gp<u32>(c.arg(2)) = count;
    *gp<u32>(c.arg(2) + 4) = maximum;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 8;
    return st::SUCCESS;
}

// ---- waits ---------------------------------------------------------------------------------

NTSYS(NtWaitForSingleObject) {
    u64 timeout_ptr = c.arg(2);
    return wait_single(c, c.arg(0), c.flag(1), gp<const u64>(timeout_ptr));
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
    return wait_handles(c, hs, count, all, c.flag(3), gp<const u64>(timeout_ptr));
}

// NtSignalAndWaitForSingleObject(SignalHandle, WaitHandle, Alertable, Timeout)
NTSYS(NtSignalAndWaitForSingleObject) {
    auto sig = wait_object(c.arg(0));
    if (!sig) return st::INVALID_HANDLE;
    if (!is_waitable_type(sig->type) || sig->sync_fd < 0) return st::UNSUCCESSFUL;
    NTSTATUS ss = st::UNSUCCESSFUL;
    switch (sig->type) {
        case ObjType::Event:
            ss = err_status(ntsync::event_set(sig->sync_fd));
            break;
        case ObjType::Mutant: {
            auto self = thread_ref();
            if (!self) return st::INVALID_HANDLE;
            u32 owner = static_cast<u32>(self->tid);
            if (!owner) return st::INVALID_PARAMETER;
            ss = err_status(ntsync::mutex_unlock(sig->sync_fd, owner));
            break;
        }
        case ObjType::Semaphore: {
            u32 prev = 0;
            ss = err_status(ntsync::semaphore_release(sig->sync_fd, 1, &prev));
            break;
        }
        default: break;
    }
    if (!nt::ok(ss)) return ss;
    u64 timeout_ptr = c.arg(3);
    return wait_single(c, c.arg(1), c.flag(2), gp<const u64>(timeout_ptr));
}

NTSYS(NtWaitForAlertByThreadId) {
    if (c.arg(1) && !AddressSpace::get().readable(c.arg(1), 8)) return st::ACCESS_VIOLATION;
    auto& th = *t_self;
    std::unique_lock lk(th.alert_mu);
    auto ready = [&] { return th.address_wake || th.exited; };
    if (c.arg(1)) {
        auto ns = wait_timeout_ns(gp<const u64>(c.arg(1)), INT64_MAX);
        auto until = std::chrono::steady_clock::time_point(std::chrono::nanoseconds(ns));
        if (!th.address_cv.wait_until(lk, until, ready)) return st::TIMEOUT;
    } else {
        th.address_cv.wait(lk, ready);
    }
    th.address_wake = false;
    return st::ALERTED;
}

NTSYS(NtDelayExecution) {
    if (!AddressSpace::get().readable(c.arg(1), sizeof(i64))) return st::ACCESS_VIOLATION;
    u64 deadline = wait_timeout_ns(gp<const u64>(c.arg(1)));
    int alert = c.flag(0) ? prepare_alert_wait() : prepare_stop_wait();
    if (alert < 0) return err_status(alert);
    // Even a zero-duration alertable delay must poll for queued APCs.
    while (!thread_terminating()) {
        int r = ntsync::wait_any(ntsync_device_fd(), &alert, 1, t_self->tid, deadline, nullptr);
        if (r == -EINTR) continue;
        if (r) return r == -ETIMEDOUT ? st::SUCCESS : err_status(r);
        if (!c.flag(0) || thread_terminating()) return st::THREAD_IS_TERMINATING;
        NTSTATUS s = deliver_alert(c, st::USER_APC);
        if (s != st::SUCCESS) return s;
    }
    return st::SUCCESS;
}

NTSYS(NtYieldExecution) {
    sched_yield();
    return st::NO_YIELD_PERFORMED;
}


}  // namespace nt
