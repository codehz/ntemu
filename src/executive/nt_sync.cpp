// Waitable objects: events, mutants, semaphores and waits. Every object is backed by a Linux
// ntsync file descriptor; state transitions go directly to the kernel and waits run on the
// session-wide /dev/ntsync device descriptor.
#include "abi/environment.hpp"
#include <sched.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>
#include <ctime>
#include <thread>
#include <type_traits>
#include <vector>

#include "boot.hpp"
#include "console.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "wire/condrv.hpp"
#include "log.hpp"
#include "key_security.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "user/user_wait.hpp"
#include "vm.hpp"

namespace nt {

template <class T>
static std::shared_ptr<T> obj_as(u64 h, ObjType t, NTSTATUS& s) {
    return ref_as<T>(h, t, s);
}

static std::shared_ptr<Object> wait_object(u64 h, NTSTATUS& s, u32 event_right = 0x100000) {
    if (h == kCurrentProcess) return process_ref();
    if (h == kCurrentThread) return thread_ref();
    HandleEntry e;
    if (!handles().entry(h, e)) s = st::INVALID_HANDLE;
    else if (e.obj->type == ObjType::Event && !(e.access & event_right)) s = st::ACCESS_DENIED;
    else return e.obj;
    return {};
}

static NTSTATUS err_status(int r) {
    if (r == 0) return st::SUCCESS;
    switch (-r) {
        case EINVAL: return st::INVALID_PARAMETER;
        case EOVERFLOW: return st::SEMAPHORE_LIMIT_EXCEEDED;
        case EPERM: return st::MUTANT_NOT_OWNED;
        case EOWNERDEAD: return st::ABANDONED;
        case EBADF: return st::INVALID_HANDLE;
        case ENOMEM: return st::NO_MEMORY;
        case EMFILE:
        case ENFILE: return st::TOO_MANY_OPENED_FILES;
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

static NTSTATUS wait_handles(Call& c, const u64* hs, u32 count, bool all, bool alertable,
                             const u64* timeout_ptr, int queue_fd = -1) {
    std::vector<std::shared_ptr<Object>> objs;
    std::vector<int> fds;
    objs.reserve(count);
    fds.reserve(count + (queue_fd >= 0));
    for (u32 i = 0; i < count; ++i) {
        NTSTATUS s = st::INVALID_HANDLE;
        auto o = wait_object(hs[i], s);
        if (!o) return s;
        if (o->type == ObjType::File) {
            auto& file = static_cast<File&>(*o);
            if (file.dev == File::Dev::Console && (file.con == static_cast<u8>(ConKind::Input) ||
                (file.con == static_cast<u8>(ConKind::CurrentIn) && file.sync_fd < 0))) {
                // The console input wait object belongs to conhost. Never set
                // it on completion of a local file operation.
                proto::BufOut q;
                q.w32(condrv::InputEvent);
                q.wbytes(file.con_sock);
                auto event = std::make_shared<Event>();
                auto status = client().console_request(q, -1, &event->sync_fd).r32();
                if (!ok(status)) return status;
                o = std::move(event);
            }
        }
        // A file's local completion event backs OVERLAPPED.hEvent == NULL.
        // Unlike server wait objects it cannot be used for a wait packet.
        if ((!is_waitable_type(o->type) && o->type != ObjType::File) || o->sync_fd < 0)
            return queue_fd >= 0 ? st::INVALID_HANDLE : st::UNSUCCESSFUL;
        fds.push_back(o->sync_fd);
        objs.push_back(std::move(o));
    }
    // The queue participates in atomic wait-all; the alert slot stays separate.
    if (queue_fd >= 0) {
        fds.push_back(queue_fd);
        ++count;
    }
    auto self = thread_ref();
    if (!self) return st::INVALID_HANDLE;
    u32 owner = static_cast<u32>(self->tid);
    if (!owner) return st::INVALID_PARAMETER;
    int dev = ntsync_device_fd();
    if (dev < 0) return st::NOT_SUPPORTED;
    int alert = alertable ? prepare_alert_wait() : prepare_stop_wait();
    if (alert < 0) return err_status(alert);
    u64 timeout_ns = wait_timeout_ns(timeout_ptr, queue_fd >= 0 ? UINT64_MAX : kMaxWaitNs);
    u32 index = 0;
    int r = 0;
    for (;;) {
        if (thread_terminating()) return st::THREAD_IS_TERMINATING;
        index = 0;
        auto wait = [&](u64 deadline) {
            return all ? ntsync::wait_all(dev, fds.data(), count, owner, deadline, &index, alert)
                       : ntsync::wait_any(dev, fds.data(), count, owner, deadline, &index, alert);
        };
        bool probe = timeout_ns && client().completion_active();
        r = wait(probe ? 0 : timeout_ns);
        if (probe && r == -ETIMEDOUT) {
            KernelClient::CompletionPause pause;
            pause.pause(client(), objs.size() == 1 ? objs.front()->server_obj : 0);
            r = wait(timeout_ns);
        }
        if (r == -EINTR) continue;
        if (r || !alert || index != count) break;
        if (!alertable || thread_terminating()) return st::THREAD_IS_TERMINATING;
        NTSTATUS s = deliver_alert(c, st::USER_APC);
        // Win32 waits expose APCs but retry bare NT alerts on the same deadline.
        if (queue_fd >= 0 && s == st::ALERTED) continue;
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

template <class T, class Request>
static NTSTATUS sync_handle(Call& c, u64 attrs, u32 access, ObjType type, Request request, bool create = false) {
    if (!AddressSpace::get().writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    std::u16string path;
    auto s = namespace_path(attrs, path);
    if (!ok(s)) return s;
    u32 flags = handle_attributes(attrs);
    auto ni = request(path, flags);
    if (!ok(ni.status)) return ni.status;
    auto fail = [&](NTSTATUS status) {
        if (ni.sync_fd >= 0) ::close(ni.sync_fd);
        client().release_object(ni.objid);
        return status;
    };
    if (ni.kind != static_cast<u32>(type)) return fail(st::OBJECT_TYPE_MISMATCH);
    u32 granted = access;
    if (type == ObjType::Event && create && ni.status == st::SUCCESS) {
        // Creation grants the initial handle before applying its DACL to opens.
        granted = cm::map_access(access, cm::event_mapping);
        if (granted & ~0x021f0003u) {
            return fail((granted & 0x01000000) ? st::PRIVILEGE_NOT_HELD : st::ACCESS_DENIED);
        }
        if (granted & 0x02000000) granted = cm::event_mapping.all;
    } else if (type == ObjType::Event) {
        s = client().check_object_access(ni.objid, access, granted, &ni.sync_fd);
        if (!ok(s)) return fail(s);
    }
    if (ni.sync_fd < 0) return fail(st::NOT_SUPPORTED);
    std::shared_ptr<Object> obj;
    if constexpr (std::is_same_v<T, Object>) obj = std::make_shared<Object>(type);
    else obj = std::make_shared<T>();
    obj->sync_fd = ni.sync_fd;
    obj->server_obj = ni.objid;
    obj->name = std::move(ni.canonical);
    *gp<u64>(c.arg(0)) = handles().insert(obj, granted, flags);
    return ni.status;
}

static NameInfo open_sync(const std::u16string& path, u32 flags) {
    return client().lookup_name(path, flags, true, true);
}

// ---- events --------------------------------------------------------------------------------

NTSYS(NtCreateEvent) {
    std::vector<u8> supplied;
    if (c.arg(2)) {
        if (!AddressSpace::get().readable(c.arg(2), sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
        const auto* oa = gp<const ObjectAttributes>(c.arg(2));
        if (oa->Length != sizeof(ObjectAttributes)) return st::INVALID_PARAMETER;
        if (oa->SecurityDescriptor) {
            auto s = cm::capture_security(oa->SecurityDescriptor, supplied);
            if (!ok(s)) return s;
        }
    }
    return sync_handle<Event>(c, c.arg(2), c.arg32(1), ObjType::Event, [&](const auto& path, u32 flags) {
        return client().create_event(path, c.arg32(3) == 0, c.flag(4), flags, std::move(supplied));
    }, true);
}

NTSYS(NtOpenEvent) {
    return sync_handle<Event>(c, c.arg(2), c.arg32(1), ObjType::Event, [](const auto& path, u32 flags) {
        return open_sync(path, flags);
    });
}

static std::shared_ptr<Event> event_handle(u64 h, NTSTATUS& s, u32 right) {
    auto obj = wait_object(h, s, right);
    if (!obj) return {};
    if (obj->type != ObjType::Event) {
        s = st::OBJECT_TYPE_MISMATCH;
        return {};
    }
    return std::static_pointer_cast<Event>(obj);
}

NTSYS(NtSetEvent) {
    NTSTATUS s;
    auto ev = event_handle(c.arg(0), s, 2);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    bool prev = false;
    int r = ntsync::event_set(ev->sync_fd, &prev);
    if (r == 0 && c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return err_status(r);
}

NTSYS(NtResetEvent) {
    NTSTATUS s;
    auto ev = event_handle(c.arg(0), s, 2);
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
    auto ev = event_handle(c.arg(0), s, 2);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    return err_status(ntsync::event_reset(ev->sync_fd, nullptr));
}

NTSYS(NtPulseEvent) {
    NTSTATUS s;
    auto ev = event_handle(c.arg(0), s, 2);
    if (!ev) return s;
    if (ev->sync_fd < 0) return st::UNSUCCESSFUL;
    bool prev = false;
    int r = ntsync::event_pulse(ev->sync_fd, &prev);
    if (r == 0 && c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1 : 0;
    return err_status(r);
}

NTSYS(NtQueryEvent) {
    NTSTATUS s;
    auto ev = event_handle(c.arg(0), s, 1);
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
    return sync_handle<Mutant>(c, c.arg(2), c.arg32(1), ObjType::Mutant, [&](const auto& path, u32 flags) {
        return client().create_mutant(path, c.flag(3), flags);
    });
}

NTSYS(NtOpenMutant) {
    return sync_handle<Mutant>(c, c.arg(2), c.arg32(1), ObjType::Mutant, open_sync);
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
    return sync_handle<Object>(c, c.arg(2), c.arg32(1), ObjType::IoCompletion, [&](const auto& path, u32 flags) {
        return create ? client().create_completion(path, flags, c.arg32(3)) : open_sync(path, flags);
    });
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
    auto target = wait_object(c.arg(2), s);
    if (!target) return s;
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
    return sync_handle<Object>(c, attrs, access, ObjType::Timer, [&](const auto& path, u32 flags) {
        return create ? client().create_timer(path, manual, flags) : open_sync(path, flags);
    });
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
    i32 initial = static_cast<i32>(c.arg32(3));
    i32 maximum = static_cast<i32>(c.arg32(4));
    if (initial > maximum) return st::INVALID_PARAMETER;
    return sync_handle<Semaphore>(c, c.arg(2), c.arg32(1), ObjType::Semaphore, [&](const auto& path, u32 flags) {
        return client().create_semaphore(path, initial, maximum, flags);
    });
}

NTSYS(NtOpenSemaphore) {
    return sync_handle<Semaphore>(c, c.arg(2), c.arg32(1), ObjType::Semaphore, open_sync);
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

u64 wait_user_messages(Call& c, u32 count, u64 handles, u32 milliseconds, u32 flags, int queue_fd) {
    constexpr u32 wait_all = 1, alertable = 2, input_available = 4;
    auto fail = [](u32 error) -> u64 {
        *gp<u32>(t_self->teb + teb::LastErrorValue) = error;  // LastErrorValue
        return UINT32_MAX;  // WAIT_FAILED
    };
    if (count >= 64 || (flags & ~(wait_all | alertable | input_available))) return fail(87);
    if (queue_fd < 0) return fail(6);
    u64 hs[63];
    if (count) {
        size_t bytes = count * sizeof(u64);
        if (!AddressSpace::get().readable(handles, bytes)) return fail(998);
        std::memcpy(hs, gp<const void>(handles), bytes);
    }
    u64 relative = -static_cast<i64>(milliseconds) * 10000;
    NTSTATUS s = wait_handles(c, hs, count, flags & wait_all, flags & alertable,
                              milliseconds == UINT32_MAX ? nullptr : &relative, queue_fd);
    // Object, abandoned, timeout and user APC statuses match Win32 WAIT_*.
    if (ok(s)) return s;
    switch (s) {
        case st::INVALID_HANDLE: return fail(6);
        case st::NO_MEMORY: return fail(8);
        case st::NOT_SUPPORTED: return fail(50);
        case st::INVALID_PARAMETER: return fail(87);
        case st::STACK_OVERFLOW: return fail(1001);
        case st::THREAD_IS_TERMINATING: return fail(995);
        default: return fail(31);  // ERROR_GEN_FAILURE
    }
}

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
    NTSTATUS s = st::INVALID_HANDLE;
    auto sig = wait_object(c.arg(0), s, 2);
    if (!sig) return s;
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
    // Destroy the lock before resuming the completion slot, including on timeout.
    KernelClient::CompletionPause pause;
    std::unique_lock lk(th.alert_mu);
    auto ready = [&] { return th.address_wake || th.exited; };
    auto ns = wait_timeout_ns(gp<const u64>(c.arg(1)), INT64_MAX);
    if (!ready() && ns && client().completion_active()) {
        lk.unlock();
        pause.pause(client());
        lk.lock();
    }
    if (c.arg(1)) {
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
        auto wait = [&](u64 until) {
            return ntsync::wait_any(ntsync_device_fd(), &alert, 1, t_self->tid, until, nullptr);
        };
        bool probe = deadline && client().completion_active();
        int r = wait(probe ? 0 : deadline);
        if (probe && r == -ETIMEDOUT) {
            KernelClient::CompletionPause pause;
            pause.pause(client());
            r = wait(deadline);
        }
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
