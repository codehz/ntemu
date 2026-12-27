// Process and thread services: information, contexts, termination, tokens.
#include <sched.h>
#include <signal.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <sys/mman.h>

#include <poll.h>
#include <algorithm>
#include <fcntl.h>
#include <cstring>
#include <cerrno>
#include <cstdio>
#include <chrono>
#include <set>

#include "boot.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "log.hpp"
#include "object.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

static bool is_self_process(u64 h) {
    if (h == kCurrentProcess) return true;
    auto o = handles().get(h);
    return o && o.get() == &process();
}

static std::shared_ptr<Thread> thread_of(Call& c, u64 h, NTSTATUS& s) {
    s = st::SUCCESS;
    if (h == kCurrentThread) {
        if (auto t = thread_ref()) return t;
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    auto o = handles().get(h);
    if (!o) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    if (o->type != ObjType::Thread) {
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    (void)c;
    return std::static_pointer_cast<Thread>(o);
}

static std::shared_ptr<Thread> local_thread_by_tid(u64 tid) {
    std::lock_guard lk(process().threads_mu);
    auto it = process().local_threads.find(tid);
    return it == process().local_threads.end() ? nullptr : it->second;
}

template <typename T>
static NTSTATUS put_fixed(u64 buf, u32 len, u32* ret, const T& v) {
    if (ret) *ret = sizeof(T);
    if (len < sizeof(T)) return st::INFO_LENGTH_MISMATCH;
    std::memcpy(gp<void>(buf), &v, sizeof(T));
    return st::SUCCESS;
}

static NTSTATUS put_ustring_info(u64 buf, u32 len, u32* ret, const std::u16string& v) {
    u32 need = sizeof(UnicodeString) + static_cast<u32>(v.size() * 2 + 2);
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    auto* us = gp<UnicodeString>(buf);
    us->Length = static_cast<u16>(v.size() * 2);
    us->MaximumLength = static_cast<u16>(v.size() * 2 + 2);
    us->pad = 0;
    us->Buffer = buf + sizeof(UnicodeString);
    std::memcpy(gp<void>(us->Buffer), v.data(), v.size() * 2);
    *gp<char16_t>(us->Buffer + v.size() * 2) = 0;
    return st::SUCCESS;
}

// ---- process information -------------------------------------------------------------------

NTSYS(NtQueryInformationProcess) {
    if (!is_self_process(c.arg(0))) {
        std::shared_ptr<Object> o = c.arg(0) == kCurrentProcess ? process_ref() : handles().get(c.arg(0));
        if (!o || o->type != ObjType::Process) return st::INVALID_HANDLE;
        auto p = std::static_pointer_cast<Process>(o);
        u32 cls = c.arg32(1);
        u64 buf = c.arg(2);
        u32 len = c.arg32(3);
        u32* ret = out_ptr<u32>(c.arg(4));
        switch (cls) {
            case 0: {  // ProcessBasicInformation
                u32 exit_status = p->exit_status.load();
                if (p->server_obj) {
                    NTSTATUS rs = client().process_exit_status(p->server_obj, exit_status);
                    if (!nt::ok(rs)) return rs;
                }
                struct {
                    u32 ExitStatus, pad0;
                    u64 PebBaseAddress, AffinityMask;
                    i32 BasePriority;
                    u32 pad1;
                    u64 UniqueProcessId, InheritedFromUniqueProcessId;
                } pbi{exit_status, 0, p->peb, (1ull << g_config.cpus) - 1, 8, 0, p->pid, p->parent_pid};
                return put_fixed(buf, len, ret, pbi);
            }
            case 0x1A: return put_fixed<u64>(buf, len, ret, 0);  // ProcessWow64Information
            case 0x1B: return put_ustring_info(buf, len, ret, device_path(p->image_path));  // ProcessImageFileName
            case 0x2B: {  // ProcessImageFileNameWin32
                std::u16string dos = p->image_path;
                if (dos.rfind(u"\\??\\", 0) == 0) dos = dos.substr(4);
                return put_ustring_info(buf, len, ret, dos);
            }
            case 0x3C: return put_ustring_info(buf, len, ret, p->command_line);  // ProcessCommandLineInformation
            default: return st::INVALID_INFO_CLASS;
        }
    }
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    auto& p = process();
    switch (cls) {
        case 0: {  // ProcessBasicInformation
            struct {
                u32 ExitStatus, pad0;
                u64 PebBaseAddress, AffinityMask;
                i32 BasePriority;
                u32 pad1;
                u64 UniqueProcessId, InheritedFromUniqueProcessId;
            } pbi{static_cast<u32>(p.exit_status.load()), 0, p.peb, (1ull << g_config.cpus) - 1, 8, 0, p.pid, p.parent_pid};
            return put_fixed(buf, len, ret, pbi);
        }
        case 1: {  // ProcessIoCounters
            u64 v[6] = {};
            return put_fixed(buf, len, ret, v);
        }
        case 3: {  // ProcessVmCounters
            u64 v[14] = {};
            u32 n = len >= 0x70 ? 0x70 : len >= 0x60 ? 0x60 : 0x58;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memcpy(gp<void>(buf), v, n);
            return st::SUCCESS;
        }
        case 4: {  // ProcessTimes
            u64 v[4] = {system_time_100ns() - interrupt_time_100ns(), 0, 0, 0};
            return put_fixed(buf, len, ret, v);
        }
        case 7: return put_fixed<u64>(buf, len, ret, 0);  // ProcessDebugPort
        case 0x0C: return put_fixed<u32>(buf, len, ret, 0);  // ProcessDefaultHardErrorMode
        case 0x14: return put_fixed<u32>(buf, len, ret, static_cast<u32>(handles().size()));  // ProcessHandleCount
        case 0x15: return put_fixed<u64>(buf, len, ret, (1ull << g_config.cpus) - 1);  // ProcessAffinityMask
        case 0x17: {  // ProcessDeviceMap
            struct {
                u32 DriveMap;
                u8 DriveType[32];
            } dm{};
            dm.DriveMap = 1u << 2;        // C:
            dm.DriveType[2] = 3;          // DRIVE_FIXED
            dm.DriveMap |= 1u << 25;      // Z:
            dm.DriveType[25] = 3;
            return put_fixed(buf, len, ret, dm);
        }
        case 0x18: return put_fixed<u32>(buf, len, ret, 1);  // ProcessSessionInformation
        case 0x1A: return put_fixed<u64>(buf, len, ret, 0);  // ProcessWow64Information
        case 0x1B: return put_ustring_info(buf, len, ret, device_path(p.image_path));  // ProcessImageFileName
        case 0x1D: return put_fixed<u32>(buf, len, ret, 0);  // ProcessBreakOnTermination
        case 0x1E: return st::PORT_NOT_SET;                   // ProcessDebugObjectHandle
        case 0x1F: return put_fixed<u32>(buf, len, ret, 1);  // ProcessDebugFlags
        case 0x22: return put_fixed<u32>(buf, len, ret, 0x0A);  // ProcessExecuteFlags
        case 0x24: return put_fixed<u32>(buf, len, ret, static_cast<u32>(p.pid * 0x9E3779B1u));  // ProcessCookie
        case 0x25: {  // ProcessImageInformation
            auto sec = AddressSpace::get().section_at(p.image_base);
            if (!sec) return st::UNSUCCESSFUL;
            auto info = image_information(sec->img);
            info.TransferAddress = p.image_base + sec->img.entry_rva;
            return put_fixed(buf, len, ret, info);
        }
        case 0x2B: {  // ProcessImageFileNameWin32
            std::u16string dos = p.image_path;
            if (dos.rfind(u"\\??\\", 0) == 0) dos = dos.substr(4);
            return put_ustring_info(buf, len, ret, dos);
        }
        case 0x2D: return put_fixed<u32>(buf, len, ret, 0);
        case 0x31: return put_fixed<u64>(buf, len, ret, 0);  // ProcessConsoleHostProcess
        case 0x33: {  // ProcessHandleInformation
            auto all = handles().snapshot();
            u64 need = 16 + 40 * all.size();
            if (ret) *ret = static_cast<u32>(need);
            if (len < need) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, need);
            *gp<u64>(buf) = all.size();
            u64 at = buf + 16;
            for (auto& [h, e] : all) {
                gp<u64>(at)[0] = h;
                gp<u64>(at)[1] = 1;
                gp<u64>(at)[2] = static_cast<u64>(e.obj.use_count());
                *gp<u32>(at + 24) = e.access;
                *gp<u32>(at + 28) = static_cast<u32>(e.obj->type) + 2;
                *gp<u32>(at + 32) = e.attributes;
                at += 40;
            }
            return st::SUCCESS;
        }
        case 0x34: {  // ProcessMitigationPolicy
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf + 4) = 0;
            if (ret) *ret = 8;
            return st::SUCCESS;
        }
        case 0x3A: {  // ProcessHandleTable
            auto all = handles().snapshot();
            u32 need = static_cast<u32>(4 * all.size());
            if (ret) *ret = need;
            if (len < need) return st::INFO_LENGTH_MISMATCH;
            for (size_t i = 0; i < all.size(); ++i) gp<u32>(buf)[i] = static_cast<u32>(all[i].first);
            return st::SUCCESS;
        }
        case 0x3C: {  // ProcessCommandLineInformation
            u64 pp = *gp<u64>(p.peb + 0x20);
            return put_ustring_info(buf, len, ret, read_ustr(pp + 0x70));
        }
        case 0x3D: return put_fixed<u8>(buf, len, ret, 0);
        case 0x12: {  // ProcessPriorityClass
            u16 v = 0x0200;
            return put_fixed(buf, len, ret, v);
        }
        case 0x26: {  // ProcessCycleTime
            u64 v[2] = {};
            return put_fixed(buf, len, ret, v);
        }
        case 0x52: return put_fixed<u32>(buf, len, ret, 0);  // ProcessDefaultCpuSet... placeholder
    }
    LOG_TRACE("[process] NtQueryInformationProcess class 0x%x not supported", cls);
    return st::INVALID_INFO_CLASS;
}

static NTSTATUS replace_tls(u64 buf, u32 len) {
    if (len < 16) return st::INFO_LENGTH_MISMATCH;
    u32 op = *gp<u32>(buf + 4);
    u32 count = std::min<u32>(*gp<u32>(buf + 8), (len - 16) / 24);
    u32 index = *gp<u32>(buf + 12);
    if (op > 1) return st::INVALID_PARAMETER;
    u32 used = 0;
    Thread* th = t_self;
    if (th && th->teb) {
        u64 teb = th->teb;
        u64 vec = *gp<u64>(teb + 0x58);
        if (vec && used < count) {
            u64 e = buf + 16 + 24ull * used++;
            u64 fresh = *gp<u64>(e + 8);
            if (op == 0) {
                *gp<u64>(e + 8) = gp<u64>(vec)[index];
                gp<u64>(vec)[index] = fresh;
            } else {
                std::memcpy(gp<void>(fresh), gp<void>(vec), 8ull * index);
                *gp<u64>(teb + 0x58) = fresh;
                *gp<u64>(e + 8) = (vec == teb + 0x58) ? 0 : vec;
            }
            *gp<u64>(e + 16) = th->tid;
            *gp<u32>(e) = 2;
        }
    }
    for (u32 i = used; i < count; ++i) *gp<u32>(buf + 16 + 24ull * i) = 0;
    LOG_TRACE("[process] tls %s %u: %u of %u threads", op ? "vector" : "index", index, used, count);
    return st::SUCCESS;
}

NTSYS(NtSetInformationProcess) {
    if (c.arg32(1) == 0x23 && is_self_process(c.arg(0))) return replace_tls(c.arg(2), c.arg32(3));
    LOG_TRACE("[process] NtSetInformationProcess class 0x%x accepted", c.arg32(1));
    return st::SUCCESS;
}

// ---- thread information --------------------------------------------------------------------

NTSYS(NtQueryInformationThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    ThreadInfo qi;
    bool have_qi = false;
    if (th->server_obj) {
        qi = client().query_thread(th->server_obj);
        if (nt::ok(qi.status)) {
            have_qi = true;
            if (qi.teb) th->teb = qi.teb;
            if (qi.start) th->start = qi.start;
            th->param = qi.param;
        }
    }
    switch (cls) {
        case 0: {  // ThreadBasicInformation
            struct {
                u32 ExitStatus, pad0;
                u64 TebBaseAddress;
                u64 UniqueProcess, UniqueThread;
                u64 AffinityMask;
                i32 Priority, BasePriority;
            } tbi{have_qi ? qi.exit_status : th->exit_status.load(), 0,
                  have_qi && qi.teb ? qi.teb : th->teb, have_qi ? qi.pid : process().pid,
                  have_qi ? qi.tid : th->tid, (1ull << g_config.cpus) - 1, 8, 0};
            return put_fixed(buf, len, ret, tbi);
        }
        case 1: {  // ThreadTimes
            u64 v[4] = {};
            return put_fixed(buf, len, ret, v);
        }
        case 9: return put_fixed<u64>(buf, len, ret, have_qi && qi.start ? qi.start : th->start);
        case 0xC: return put_fixed<u32>(buf, len, ret, have_qi ? (qi.last ? 1u : 0u) : 1u);  // ThreadAmILastThread
        case 0x10: return put_fixed<u32>(buf, len, ret, 0);
        case 0x11: return put_fixed<u8>(buf, len, ret, 0);
        case 0x14: return put_fixed<u32>(buf, len, ret, 0);
        case 0x16: return put_fixed<u32>(buf, len, ret, 2);
        case 0x17: {
            u64 v[2] = {};
            return put_fixed(buf, len, ret, v);
        }
        case 0x18: return put_fixed<u32>(buf, len, ret, 5);
        case 0x19: return put_fixed<u32>(buf, len, ret, 8);
        case 0x1E: return put_fixed<u32>(buf, len, ret, 0);
        case 0x26: return put_ustring_info(buf, len, ret, u"");
    }
    LOG_TRACE("[thread] NtQueryInformationThread class 0x%x not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtSetInformationThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (c.arg32(1) == 10) {  // ThreadZeroTlsCell
        u32 i = *gp<u32>(c.arg(2));
        if (th->teb) {
            u64 cells = th->teb + 0x1480;
            if (i >= 64) {
                cells = *gp<u64>(th->teb + 0x1780);
                if (cells) cells -= 64 * 8;
            }
            if (cells) *gp<u64>(cells + u64(i) * 8) = 0;
        }
    }
    return st::SUCCESS;
}

NTSYS(NtOpenThread) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u64 cid = c.arg(3);
    if (!cid) return st::OBJECT_NAME_NOT_FOUND;
    u64 pid = *gp<u64>(cid);
    u64 tid = *gp<u64>(cid + 8);

    auto ti = client().open_thread(pid, tid);
    if (!nt::ok(ti.status)) return st::OBJECT_NAME_NOT_FOUND;
    std::shared_ptr<Thread> chosen;
    if (pid == 0 || pid == process().pid) {
        auto self = thread_ref();
        if (self && tid == self->tid && (!self->server_obj || self->server_obj == ti.objid)) chosen = self;
        if (!chosen) {
            auto local = local_thread_by_tid(tid);
            if (local && (!local->server_obj || local->server_obj == ti.objid)) chosen = local;
        }
    }
    if (!chosen) {
        auto th = std::make_shared<Thread>();
        th->pid = ti.pid;
        th->tid = ti.tid;
        th->server_obj = ti.objid;
        th->start = ti.start;
        th->param = ti.param;
        th->teb = ti.teb;
        th->stack_base = ti.stack_base;
        th->stack_alloc = ti.stack_alloc;
        th->create_time = ti.create_time;
        th->suspended.store(ti.suspended);
        NTSTATUS fs = client().get_sync_fd(ti.objid, th->sync_fd);
        if (!nt::ok(fs) || th->sync_fd < 0) {
            client().release_object(ti.objid);
            return nt::ok(fs) ? st::UNSUCCESSFUL : fs;
        }
        chosen = th;
    }
    *gp<u64>(handle_out) = handles().insert(chosen, access, handle_attributes(attrs));
    return st::SUCCESS;
}

NTSYS(NtOpenProcess) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u64 cid = c.arg(3);
    u64 pid = cid ? *gp<u64>(cid) : process().pid;
    auto pi = client().open_process(pid);
    if (!nt::ok(pi.status)) return st::OBJECT_NAME_NOT_FOUND;
    if (pid == process().pid) {
        *gp<u64>(handle_out) = handles().insert(process_ref(), access, handle_attributes(attrs));
        return st::SUCCESS;
    }
    auto p = std::make_shared<Process>();
    p->pid = pi.pid;
    p->parent_pid = pi.parent_pid;
    p->image_path = pi.image_path;
    p->create_time = pi.create_time;
    p->command_line = pi.command_line;
    auto st_ps = client().process_state(pi.objid);
    if (nt::ok(st_ps.status)) {
        p->host_pid = st_ps.host_pid;
        p->peb = st_ps.peb;
        p->image_base = st_ps.image_base;
    }
    p->host_pid = pi.host_pid;
    p->server_obj = pi.objid;
    NTSTATUS pfs = client().get_sync_fd(pi.objid, p->sync_fd);
    if (!nt::ok(pfs) || p->sync_fd < 0) {
        client().release_object(pi.objid);
        return nt::ok(pfs) ? st::UNSUCCESSFUL : pfs;
    }
    *gp<u64>(handle_out) = handles().insert(p, access, handle_attributes(attrs));
    return st::SUCCESS;
}

namespace {
thread_local bool has_timer_apcs = false;

NTSTATUS notify(Thread* th, const UserApc* apc) {
    std::lock_guard lk(th->alert_mu);
    if (th->exited) return st::THREAD_IS_TERMINATING;
    if (th->alert_fd >= 0 && !th->alerted && th->apcs.empty() && ntsync::event_set(th->alert_fd) < 0)
        return st::UNSUCCESSFUL;
    if (apc) th->apcs.push_back(*apc);
    else th->alerted = true;
    return st::SUCCESS;
}

NTSTATUS notify_thread(Call& c, const UserApc* apc) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (th->pid != process().pid) return st::NOT_SUPPORTED;
    return notify(th.get(), apc);
}

NTSTATUS queue_apc(Call& c, int first) {
    UserApc apc{c.arg(first), c.arg(first + 1), c.arg(first + 2), c.arg(first + 3)};
    if (!apc.routine) return st::INVALID_PARAMETER;
    return notify_thread(c, &apc);
}

struct ApcFrame {
    Context ctx;
    u8 context_ex[0x20];
    u32 type, flags;
    u64 reserved[2];
    u64 rip, cs, eflags, rsp, ss;
};
static_assert(offsetof(ApcFrame, type) == 0x4f0);
}  // namespace

NTSYS(NtQueueApcThread) { return queue_apc(c, 1); }
NTSYS(NtQueueApcThreadEx) { return c.arg(1) ? st::NOT_SUPPORTED : queue_apc(c, 2); }
NTSYS(NtQueueApcThreadEx2) { return c.arg(1) || c.arg32(2) ? st::NOT_SUPPORTED : queue_apc(c, 3); }
NTSYS(NtAlertThread) { return notify_thread(c, nullptr); }

NTSYS(NtAlertThreadByThreadId) {
    auto th = local_thread_by_tid(c.arg(0));
    if (!th) return st::INVALID_CID;
    std::lock_guard lock(th->alert_mu);
    if (th->exited) return st::THREAD_IS_TERMINATING;
    th->address_wake = true;
    th->address_cv.notify_one();
    return st::SUCCESS;
}

NTSYS(NtAlertThreadByThreadIdEx) {
    // The address supplied by ntdll is a wake hint, not a guest handle.
    return sys_NtAlertThreadByThreadId(c);
}

NTSTATUS enqueue_apc(Thread& th, const UserApc& apc) {
    return notify(&th, &apc);
}

int prepare_stop_wait() {
    auto& th = *t_self;
    std::lock_guard lk(th.alert_mu);
    if (th.stop_fd < 0) th.stop_fd = ntsync::create_event(ntsync_device_fd(), true, th.exited);
    return th.stop_fd;
}

int prepare_alert_wait(bool timer) {
    if (timer) has_timer_apcs = true;
    auto& th = *t_self;
    std::lock_guard lk(th.alert_mu);
    if (th.alert_fd < 0)
        th.alert_fd = ntsync::create_event(ntsync_device_fd(), true, th.exited || th.alerted || !th.apcs.empty());
    return th.alert_fd;
}

// KiUserApcDispatcher reads the home slots at RSP and calls NtContinueEx
// with TestAlert set. Each subsequent APC reuses the original resume stack.
NTSTATUS deliver_alert(Call& c, NTSTATUS resume_status) {
    auto& th = *t_self;
    std::lock_guard lk(th.alert_mu);
    if (th.alerted) {
        th.alerted = false;
        if (!has_timer_apcs && th.apcs.empty() && th.alert_fd >= 0) ntsync::event_reset(th.alert_fd);
        return st::ALERTED;
    }
    if (has_timer_apcs && th.apcs.empty()) {
        // Reset before dequeuing: an expiry racing the RPC either participates
        // in this dequeue or leaves the event set for the next wait.
        ntsync::event_reset(th.alert_fd);
        u64 routine, context, fired;
        if (client().take_timer_apc(routine, context, fired))
            th.apcs.push_back({routine, context, static_cast<u32>(fired), fired >> 32});
    }
    if (th.apcs.empty()) return st::SUCCESS;
    if (!g_ntdll.KiUserApcDispatcher) return st::NOT_SUPPORTED;
    u64 top = align_down(c.rsp(), 16);
    if (top < sizeof(ApcFrame)) return st::STACK_OVERFLOW;
    u64 sp = top - sizeof(ApcFrame);
    if (!AddressSpace::get().writable(sp, sizeof(ApcFrame))) return st::STACK_OVERFLOW;
    auto& frame = *gp<ApcFrame>(sp);
    auto& ctx = frame.ctx;
    context_from_uc(c.uc, ctx);
    if (!c.replaced) ctx.Rax = resume_status;
    const auto& a = th.apcs.front();
    ctx.P1Home = a.context;
    ctx.P2Home = a.arg1;
    ctx.P3Home = a.arg2;
    ctx.P4Home = a.routine;
    std::memset(frame.context_ex, 0, sizeof(frame.context_ex));
    frame.type = 2; // KCONTINUE_APC
    frame.flags = 1; // KCONTINUE_FLAG_TEST_ALERT
    frame.reserved[0] = frame.reserved[1] = 0;
    frame.rip = ctx.Rip;
    frame.cs = ctx.SegCs;
    frame.eflags = ctx.EFlags;
    frame.rsp = ctx.Rsp;
    frame.ss = ctx.SegSs;
    th.apcs.pop_front();
    if (!has_timer_apcs && th.apcs.empty() && th.alert_fd >= 0) ntsync::event_reset(th.alert_fd);
    c.reg(REG_RSP) = sp;
    c.reg(REG_RIP) = g_ntdll.KiUserApcDispatcher;
    c.reg(REG_EFL) &= ~0x500ull;
    c.replaced = true;
    return st::USER_APC;
}

NTSYS(NtTestAlert) {
    NTSTATUS s = deliver_alert(c, st::SUCCESS);
    return s == st::USER_APC ? st::SUCCESS : s;
}

// ---- contexts and exceptions -----------------------------------------------------------------

NTSYS(NtContinue) {
    bool test = c.flag(1);
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(0)), sizeof(ctx));
    apply_context(c, ctx);
    if (test) deliver_alert(c, st::SUCCESS);
    return st::SUCCESS;
}

NTSYS(NtContinueEx) {
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(0)), sizeof(ctx));
    u64 arg = c.arg(1);
    bool test = arg != 0;
    if (arg > 0xff) {
        if (!AddressSpace::get().readable(arg, 8)) return st::ACCESS_VIOLATION;
        test = (*gp<u32>(arg + 4) & 1) != 0;
    }
    apply_context(c, ctx);
    if (test) deliver_alert(c, st::SUCCESS);
    return st::SUCCESS;
}

static bool wait_thread_parked(ThreadControl* page, u32 want, int timeout_ms = 1000) {
    if (!page) return false;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (__atomic_load_n(&page->parked, __ATOMIC_ACQUIRE) != want) {
        auto left = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return false;
        timespec ts{static_cast<time_t>(left / 1000000000LL), static_cast<long>(left % 1000000000LL)};
        long r = ::syscall(SYS_futex, &page->parked, FUTEX_WAIT, want == 1u ? 0u : 1u, &ts, nullptr, 0);
        if (r != 0 && errno != EAGAIN && errno != ETIMEDOUT && errno != EINTR) return false;
    }
    return true;
}

static NTSTATUS suspend_for_context(const std::shared_ptr<Thread>& th, ThreadControl* page, bool& auto_suspend) {
    auto_suspend = false;
    if (__atomic_load_n(&page->suspended, __ATOMIC_ACQUIRE) == 0) {
        if (!th->server_obj) return st::NOT_SUPPORTED;
        NTSTATUS rs = client().set_thread_suspended(th->server_obj, true, nullptr);
        if (!nt::ok(rs)) return rs;
        th->suspended.store(true);
        auto_suspend = true;
    }
    if (!wait_thread_parked(page, 1)) {
        if (auto_suspend) {
            client().set_thread_suspended(th->server_obj, false, nullptr);
            th->suspended.store(false);
        }
        return st::TIMEOUT;
    }
    return st::SUCCESS;
}

static NTSTATUS resume_from_context(const std::shared_ptr<Thread>& th, ThreadControl* page, bool auto_suspend,
                                    bool wait_cleared) {
    if (!auto_suspend) return st::SUCCESS;
    NTSTATUS rs = client().set_thread_suspended(th->server_obj, false, nullptr);
    if (!nt::ok(rs)) return rs;
    th->suspended.store(false);
    if (wait_cleared) wait_thread_parked(page, 0);
    return st::SUCCESS;
}

NTSYS(NtGetContextThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    u64 out = c.arg(1);
    if (!out) return st::ACCESS_VIOLATION;
    u32 flags = *gp<u32>(out);
    if (th.get() == t_self) {
        Context cur;
        context_from_uc(c.uc, cur);
        cur.ContextFlags = flags;
        cur.Rax = st::SUCCESS;
        std::memcpy(gp<void>(out), &cur, sizeof(cur));
        return st::SUCCESS;
    }
    ThreadControl* page = th->suspend_gate;
    if (!page) return st::NOT_SUPPORTED;
    bool auto_suspend = false;
    NTSTATUS es = suspend_for_context(th, page, auto_suspend);
    if (!nt::ok(es)) return es;
    Context cur = page->context;
    cur.ContextFlags = flags;
    std::memcpy(gp<void>(out), &cur, sizeof(cur));
    NTSTATUS rs = resume_from_context(th, page, auto_suspend, true);
    return nt::ok(rs) ? st::SUCCESS : rs;
}

NTSYS(NtSetContextThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (!c.arg(1)) return st::ACCESS_VIOLATION;
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(1)), sizeof(ctx));
    if (th.get() == t_self) {
        apply_context(c, ctx);
        return st::SUCCESS;
    }
    ThreadControl* page = th->suspend_gate;
    if (!page) return st::NOT_SUPPORTED;
    bool auto_suspend = false;
    NTSTATUS es = suspend_for_context(th, page, auto_suspend);
    if (!nt::ok(es)) return es;
    page->context = ctx;
    __atomic_store_n(&page->apply, 1u, __ATOMIC_RELEASE);
    NTSTATUS rs = resume_from_context(th, page, auto_suspend, true);
    return nt::ok(rs) ? st::SUCCESS : rs;
}

NTSYS(NtRaiseException) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(ExceptionRecord)) || !vm.readable(c.arg(1), sizeof(Context)))
        return st::ACCESS_VIOLATION;
    ExceptionRecord record;
    std::memcpy(&record, gp<void>(c.arg(0)), sizeof(record));
    if (record.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS) return st::INVALID_PARAMETER;
    if (!c.flag(2)) {
        LOG_WARN("[exception] unhandled 0x%x at %llx", record.ExceptionCode, (unsigned long long)record.ExceptionAddress);
        exit_process(record.ExceptionCode);
    }
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(1)), sizeof(ctx));
    return dispatch_exception(c, record, ctx);
}

// ---- termination ----------------------------------------------------------------------------

NTSYS(NtTerminateProcess) {
    u64 h = c.arg(0);
    u32 status = c.arg32(1);
    if (h == 0) return st::SUCCESS;  // ends the other threads and lets the caller continue
    std::shared_ptr<Object> o;
    if (h == kCurrentProcess) {
        o = process_ref();
    } else {
        o = handles().get(h);
        if (!o || o->type != ObjType::Process) return st::INVALID_HANDLE;
    }
    if (o.get() == &process()) exit_process(status);
    if (!o->server_obj) return st::INVALID_HANDLE;
    client().terminate_process(o->server_obj, status);
    return st::SUCCESS;
}

NTSYS(NtTerminateThread) {
    u64 h = c.arg(0);
    std::shared_ptr<Thread> th;
    if (!h) {
        th = thread_ref();
        if (!th) return st::INVALID_HANDLE;
    } else {
        NTSTATUS s;
        th = thread_of(c, h, s);
        if (!th) return s;
    }
    u32 status = c.arg32(1);
    if (th.get() == t_self) {
        exit_current_thread(status);
        return st::SUCCESS;
    }
    if (!th->server_obj) return st::INVALID_HANDLE;
    client().terminate_thread(th->server_obj, status);
    if (th->pid == process().pid) {
        if (auto local = local_thread_by_tid(th->tid)) local->close_alerts();
    }
    return st::SUCCESS;
}

NTSTATUS create_guest_thread(u64 start, u64 param, u32 flags, u64 reserve, std::shared_ptr<Thread>& th) {
    auto ti = client().create_thread(process().server_obj, start, param, flags);
    if (!nt::ok(ti.status)) return ti.status;
    th = std::make_shared<Thread>();
    th->pid = process().pid;
    th->tid = ti.tid;
    th->server_obj = ti.objid;
    th->start = start;
    th->param = param;
    th->suspended.store((flags & 1) != 0);
    NTSTATUS tfs = client().get_sync_fd(ti.objid, th->sync_fd);
    if (!nt::ok(tfs) || th->sync_fd < 0) {
        client().terminate_thread(ti.objid, st::UNSUCCESSFUL);
        client().release_object(ti.objid);
        return nt::ok(tfs) ? st::UNSUCCESSFUL : tfs;
    }
    if (!reserve) reserve = exe_image().img.stack_reserve;
    if (!reserve) reserve = 1u << 20;
    NTSTATUS rs = setup_thread_memory(th.get(), reserve);
    if (!nt::ok(rs)) {
        client().terminate_thread(th->server_obj, rs);
        client().release_object(th->server_obj);
        return rs;
    }
    int gate_fd = -1;
    client().set_thread_info(th->server_obj, th->teb, th->stack_base, th->stack_alloc, &gate_fd);
    th->suspend_gate = map_thread_gate(gate_fd);
    {
        std::lock_guard lk(process().threads_mu);
        process().local_threads[th->tid] = th;
    }
    return st::SUCCESS;
}

NTSYS(NtCreateThreadEx) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u64 process_handle = c.arg(3);
    if (!handle_out) return st::ACCESS_VIOLATION;
    if (process_handle != kCurrentProcess) {
        auto po = handles().get(process_handle);
        if (!po || po->type != ObjType::Process) return st::INVALID_HANDLE;
        if (po.get() != &process()) return st::NOT_SUPPORTED;
    }
    std::shared_ptr<Thread> th;
    NTSTATUS s = create_guest_thread(c.arg(4), c.arg(5), c.arg32(6), c.arg(9), th);
    if (!ok(s)) return s;
    *gp<u64>(handle_out) = handles().insert(th, access, handle_attributes(attrs));
    spawn_guest_thread(process_ref(), th);
    if (u64 alist = c.arg(10)) {
        if (AddressSpace::get().readable(alist, 8)) {
            u64 total = *gp<u64>(alist);
            if (total >= 8) {
                u32 count = static_cast<u32>((total - 8) / 0x20);
                u64 at = alist + 8;
                for (u32 i = 0; i < count; ++i, at += 0x20) {
                    if (!AddressSpace::get().readable(at, 0x20)) break;
                    u64 attribute = *gp<u64>(at);
                    u64 size = *gp<u64>(at + 8);
                    u64 value = *gp<u64>(at + 0x10);
                    u64 number = attribute & 0xFFFFu;
                    if (number == 3 && value && size >= 16 && AddressSpace::get().writable(value, 16)) {
                        *gp<u64>(value) = process().pid;
                        *gp<u64>(value + 8) = th->tid;
                    } else if (number == 4 && value && size >= 8 && AddressSpace::get().writable(value, 8)) {
                        *gp<u64>(value) = th->teb;
                    }
                }
            }
        }
    }
    return st::SUCCESS;
}

NTSYS(NtResumeThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    bool prev = th->suspended.load();
    if (th->server_obj) {
        NTSTATUS rs = client().set_thread_suspended(th->server_obj, false, nullptr);
        if (!nt::ok(rs)) return rs;
    }
    th->suspended.store(false);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1u : 0u;
    return st::SUCCESS;
}

NTSYS(NtAlertResumeThread) {
    auto s = notify_thread(c, nullptr);
    return ok(s) ? sys_NtResumeThread(c) : s;
}

NTSYS(NtSuspendThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    bool prev = th->suspended.exchange(true);
    if (th->server_obj) {
        NTSTATUS rs = client().set_thread_suspended(th->server_obj, true, nullptr);
        if (!nt::ok(rs)) return rs;
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1u : 0u;
    return st::SUCCESS;
}

static std::u16string read_pp_ustr(u64 pp, u32 off, bool normalized) {
    const auto* us = gp<const UnicodeString>(pp + off);
    u64 buf = us->Buffer;
    if (!buf || !us->Length) return {};
    if (!normalized) buf += pp;
    return std::u16string(gp<const char16_t>(buf), us->Length / 2);
}

// Environment is separately allocated, unlike the inline relative UNICODE_STRINGs.
static NTSTATUS child_environment(u64 pp, u64& addr, size_t& bytes) {
    addr = *gp<u64>(pp + 0x80);
    if (!addr) {
        u64 parent = *gp<u64>(process().peb + 0x20);
        if (!AddressSpace::get().readable(parent, 0x88)) return st::ACCESS_VIOLATION;
        addr = *gp<u64>(parent + 0x80);
    }
    if (addr & 1) return st::INVALID_PARAMETER;
    bool zero = false;
    for (bytes = 0; bytes < kMaxEnvironmentBytes;) {
        u64 cur = addr + bytes;
        size_t n = std::min<size_t>(4096 - (cur & 4095), kMaxEnvironmentBytes - bytes);
        if (!AddressSpace::get().readable(cur, n)) return st::ACCESS_VIOLATION;
        auto* p = gp<const char16_t>(cur);
        for (size_t i = 0; i < n / 2; ++i) {
            bytes += 2;
            if (!p[i] && zero) return st::SUCCESS;
            zero = !p[i];
        }
    }
    return st::INVALID_PARAMETER;
}

static bool spawn_child_host(u64 pid, u64 auth, u64 env, size_t bytes) {
    // Keep large blocks out of both the server's RPC packet and Linux argv/envp.
    int fd = ::memfd_create("ntemu-env", MFD_CLOEXEC);
    if (fd < 0) return false;
    if (::write(fd, gp<const void>(env), bytes) != static_cast<ssize_t>(bytes)) {
        ::close(fd);
        return false;
    }
    pid_t p = ::fork();
    if (p != 0) ::close(fd);
    if (p < 0) return false;
    if (p == 0) {
        ::setsid();
        pid_t p2 = ::fork();
        if (p2 != 0) ::_exit(0);
        char ps[32], as[32], ls[16];
        std::snprintf(ps, sizeof(ps), "%llu", static_cast<unsigned long long>(pid));
        std::snprintf(as, sizeof(as), "%llu", static_cast<unsigned long long>(auth));
        std::snprintf(ls, sizeof(ls), "%d", g_verbose);
        std::string root = fs_root();
        if (fd == kChildEnvironmentFd) {
            if (::fcntl(fd, F_SETFD, 0) < 0) ::_exit(127);
        } else if (::dup2(fd, kChildEnvironmentFd) < 0) ::_exit(127);
        ::syscall(SYS_close_range, kChildEnvironmentFd + 1, ~0u, 0);
        ::execl("/proc/self/exe", "ntemu", "--child", ps, as, root.c_str(), ls, static_cast<char*>(nullptr));
        ::_exit(127);
    }
    int st = 0;
    while (::waitpid(p, &st, 0) < 0 && errno == EINTR) {
    }
    return true;
}

static NTSTATUS wait_child_ready(u64 proc_obj, int ready_fd, ProcessStateInfo& out) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) return st::UNSUCCESSFUL;
        pollfd pfd{ready_fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, static_cast<int>(left.count()));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return st::UNSUCCESSFUL;
        }
        if (pr == 0) return st::UNSUCCESSFUL;
        u64 v = 0;
        ssize_t r = ::read(ready_fd, &v, sizeof(v));
        (void)r;
        out = client().process_state(proc_obj);
        if (!nt::ok(out.status)) return out.status;
        if (out.ready) return st::SUCCESS;
        if (out.exited) return st::UNSUCCESSFUL;
    }
}

static void fill_process_attributes(u64 alist, u64 pid, u64 tid, u64 teb, const SectionImageInformation* img) {
    if (!alist || !AddressSpace::get().readable(alist, 8)) return;
    u64 total = *gp<u64>(alist);
    if (total < 8) return;
    u32 count = static_cast<u32>((total - 8) / 0x20);
    u64 at = alist + 8;
    for (u32 i = 0; i < count; ++i, at += 0x20) {
        if (!AddressSpace::get().readable(at, 0x20)) break;
        u64 attribute = *gp<u64>(at);
        u64 size = *gp<u64>(at + 8);
        u64 value = *gp<u64>(at + 0x10);
        u64 number = attribute & 0xFFFFu;
        if (number == 3 && value && size >= 16 && AddressSpace::get().writable(value, 16)) {
            *gp<u64>(value) = pid;
            *gp<u64>(value + 8) = tid;
        } else if (number == 4 && value && size >= 8 && AddressSpace::get().writable(value, 8)) {
            *gp<u64>(value) = teb;
        } else if (number == 6 && value && img && size >= sizeof(SectionImageInformation) &&
                   AddressSpace::get().writable(value, sizeof(SectionImageInformation))) {
            std::memcpy(gp<void>(value), img, sizeof(SectionImageInformation));
        }
    }
}
static void fill_create_info(u64 ci_ptr, const ProcessStateInfo& ps, u64 file_handle, u64 section_handle) {
    if (!ci_ptr || !AddressSpace::get().readable(ci_ptr, 0x10)) return;
    u64 size = *gp<u64>(ci_ptr);
    auto put = [&](u32 off, const void* src, size_t n) {
        if (off + n <= size && AddressSpace::get().writable(ci_ptr + off, n))
            std::memcpy(gp<void>(ci_ptr + off), src, n);
    };
    u32 success = 6;  // PsCreateSuccess
    put(8, &success, sizeof(success));
    u32 z32 = 0;
    u64 z64 = 0;
    put(0x10, &z32, 4);            // OutputFlags
    put(0x18, &file_handle, 8);    // FileHandle
    put(0x20, &section_handle, 8); // SectionHandle
    put(0x28, &ps.pp, 8);          // UserProcessParametersNative
    put(0x30, &z32, 4);
    put(0x34, &z32, 4);
    put(0x38, &ps.peb, 8);         // PebAddressNative
    put(0x40, &z32, 4);
    put(0x48, &z64, 8);            // ManifestAddress
    put(0x50, &z32, 4);            // ManifestSize
}

NTSYS(NtCreateUserProcess) {
    u64 process_out = c.arg(0);
    u64 thread_out = c.arg(1);
    u32 process_access = c.arg32(2);
    u32 thread_access = c.arg32(3);
    // CreateProcess requests MAXIMUM_ALLOWED. Store the granted rights on
    // the new handles, not the request bit, for later PROCESS_DUP_HANDLE checks.
    constexpr u32 maximum_allowed = 0x02000000;
    if (process_access & maximum_allowed) process_access = 0x1fffff;
    if (thread_access & maximum_allowed) thread_access = 0x1fffff;
    u64 process_attrs = c.arg(4);
    u64 thread_attrs = c.arg(5);
    u32 process_flags = c.arg32(6);
    u32 thread_flags = c.arg32(7);
    u64 pp = c.arg(8);
    u64 ci_ptr = c.arg(9);
    if (!process_out || !thread_out) return st::ACCESS_VIOLATION;
    if (!pp || !AddressSpace::get().readable(pp, 0x88)) return st::ACCESS_VIOLATION;
    u64 env;
    size_t env_bytes;
    NTSTATUS es = child_environment(pp, env, env_bytes);
    if (!ok(es)) return es;
    u32 pp_flags = *gp<u32>(pp + 0x8);
    bool normalized = (pp_flags & 1) != 0;
    std::u16string image = read_pp_ustr(pp, 0x60, normalized);
    std::u16string cmdline = read_pp_ustr(pp, 0x70, normalized);
    std::u16string cwd = read_pp_ustr(pp, 0x38, normalized);
    LOG_TRACE("[process] NtCreateUserProcess flags=%x thread=%x ppflags=%x image=%s cwd=%s ci=%llx",
              process_flags, thread_flags, pp_flags, narrow(image).c_str(), narrow(cwd).c_str(),
              (unsigned long long)ci_ptr);
    if (ci_ptr && AddressSpace::get().readable(ci_ptr, 0x10))
        LOG_TRACE("[process] create info size %llu state %u", (unsigned long long)*gp<u64>(ci_ptr),
                  *gp<u32>(ci_ptr + 8));
    if (image.empty()) {
        LOG_TRACE("[process] NtCreateUserProcess: empty ImagePathName (pp flags %x)", pp_flags);
        return st::INVALID_PARAMETER;
    }
    image = dos_to_nt(image);
    if (cmdline.empty()) cmdline = image;
    if (cwd.empty()) cwd = g_config.cwd;
    u32 create_flags = process_flags | ((thread_flags & 1u) ? 0x200u : 0u);
    std::vector<InheritedHandle> inherited;
    if (process_flags & (0x4u | 0x100u)) {
        // STARTUPINFOEX supplies PS_ATTRIBUTE_HANDLE_LIST when close_fds is
        // requested with redirected streams. Don't leak unrelated pipe writers.
        std::set<u64> allowed;
        u64 list = c.arg(10);
        if (list) {
            auto& as = AddressSpace::get();
            if (!as.readable(list, 8)) return st::ACCESS_VIOLATION;
            u64 total = *gp<u64>(list);
            if (total < 8 || (total - 8) % 32 || total > 65536) return st::INVALID_PARAMETER;
            if (!as.readable(list, total)) return st::ACCESS_VIOLATION;
            for (u64 at = list + 8; at < list + total; at += 32) {
                if (*gp<u64>(at) != 0x2000b) continue;
                u64 size = *gp<u64>(at + 8), ptr = *gp<u64>(at + 16);
                if (!size || size % 8 || !allowed.empty()) return st::INVALID_PARAMETER;
                if (!as.readable(ptr, size)) return st::ACCESS_VIOLATION;
                for (u64 i = 0; i < size; i += 8) allowed.insert(*gp<u64>(ptr + i));
            }
        }
        auto all = handles().snapshot();
        for (auto& [h, e] : all) {
            if (!(e.attributes & 0x2u) || !e.obj) continue;
            if (!allowed.empty() && !allowed.contains(h)) continue;
            InheritedHandle ih;
            ih.handle = h;
            ih.access = e.access;
            ih.attributes = e.attributes;
            if (e.obj->server_obj) {
                ih.objid = e.obj->server_obj;
            } else if (e.obj->type == ObjType::File) {
                auto f = std::static_pointer_cast<File>(e.obj);
                if (f->dev == File::Dev::Null) {
                    ih.kind = 2;
                } else if (f->dev == File::Dev::Console) {
                    ih.kind = 1;
                    ih.con_kind = f->con;
                    ih.console_sock = f->con_sock.empty() ? console_socket() : f->con_sock;
                } else continue;
            } else {
                continue;
            }
            inherited.push_back(std::move(ih));
        }
    }

    // Console policy. KernelBase encodes the child's console request in the child's
    // RTL_USER_PROCESS_PARAMETERS.ConsoleHandle; see the value table below.
    u64 child_console = AddressSpace::get().readable(pp, 0x40) ? *gp<u64>(pp + 0x10) : 0;
    u64 child_std[3] = {0, 0, 0};
    if (AddressSpace::get().readable(pp, 0x40)) {
        child_std[0] = *gp<u64>(pp + 0x20);
        child_std[1] = *gp<u64>(pp + 0x28);
        child_std[2] = *gp<u64>(pp + 0x30);
    }
    // Windows 11 KernelBase values (observed in the child process parameters):
    //   -1 (0xffff...ffff)   DETACHED_PROCESS / no console
    //   -2 (0xffff...fffe)   CREATE_NEW_CONSOLE, allocate a console with a window
    //   -3 (0xffff...fffd)   CREATE_NO_WINDOW, allocate a hidden console
    //   any other nonzero   inherit the parent's console reference
    constexpr u64 kConsoleDetached = ~0ull;
    constexpr u64 kConsoleAlloc = ~0ull - 1;
    constexpr u64 kConsoleAllocNoWindow = ~0ull - 2;
    bool inherit_console = child_console != 0 && child_console != kConsoleDetached &&
                           child_console != kConsoleAlloc && child_console != kConsoleAllocNoWindow;
    std::string child_console_sock;
    u64 std_want[3] = {0, 0, 0};
    if (child_console == kConsoleAlloc || child_console == kConsoleAllocNoWindow) {
        // Create a console host for the child. A windowed request tries a Linux terminal first and
        // falls back to a hidden console when there is no display/emulator.
        std::string sock = console_alloc_socket_path();
        std::string err;
        bool want_window = child_console == kConsoleAlloc;
        bool started = false;
        if (want_window) {
            started = console_spawn_host(sock, false, true, err);
            if (started) started = console_wait_host(sock, 5000);
            if (!started)
                LOG_INFO("[console] new terminal for child unavailable (%s), using hidden console", err.c_str());
        }
        if (!started) {
            err.clear();
            started = console_spawn_host(sock, false, false, err);
            if (started) started = console_wait_host(sock, 3000);
        }
        if (started) {
            child_console_sock = sock;
            std_want[0] = 1;  // fresh unbound console input
            std_want[1] = 2;  // fresh unbound console output
            std_want[2] = 2;
        } else {
            LOG_INFO("[console] cannot start console host for child: %s", err.c_str());
        }
    } else if (inherit_console && console_attached()) {
        // Inherit the parent's console.
        child_console_sock = console_socket();
    }
    // STARTF_USESTDHANDLES arrives as explicit child process params. Handles with value 0
    // or -1 mean "no explicit standard handle" when the child is on a named console device.
    if (child_std[0] && child_std[0] != ~0ull) std_want[0] = child_std[0];
    if (child_std[1] && child_std[1] != ~0ull) std_want[1] = child_std[1];
    if (child_std[2] && child_std[2] != ~0ull) std_want[2] = child_std[2];
    // Without explicit handles, a child that inherits the console keeps console standard
    // handles when its parent had them, and inheritable file/pipe handles otherwise.
    if (inherit_console && !child_std[0] && !child_std[1] && !child_std[2] && !child_console_sock.empty()) {
        u64 parent_pp = process().peb ? *gp<u64>(process().peb + 0x20) : 0;
        if (parent_pp && AddressSpace::get().readable(parent_pp, 0x40)) {
            constexpr u32 kStdOff[3] = {0x20, 0x28, 0x30};
            for (int i = 0; i < 3; ++i) {
                u64 ph = *gp<u64>(parent_pp + kStdOff[i]);
                if (!ph || ph == ~0ull) continue;
                HandleEntry pe;
                if (!handles().entry(ph, pe) || !pe.obj) continue;
                if (pe.obj->type == ObjType::File) {
                    auto pf = std::static_pointer_cast<File>(pe.obj);
                    if (pf->dev == File::Dev::Console) {
                        std_want[i] = i == 0 ? 1 : 2;
                        continue;
                    }
                }
                if ((pe.attributes & 0x2u) && pe.obj->server_obj) std_want[i] = ph;
            }
        }
    }
    LOG_TRACE("[process] child console=%llx -> sock='%s' std %llx/%llx/%llx", (unsigned long long)child_console,
              child_console_sock.c_str(), (unsigned long long)std_want[0], (unsigned long long)std_want[1],
              (unsigned long long)std_want[2]);

    auto ci = client().create_process(image, cmdline, cwd, create_flags, inherited, child_console_sock,
                                      std_want[0], std_want[1], std_want[2]);
    if (!nt::ok(ci.status)) {
        LOG_TRACE("[process] create_process failed 0x%x", ci.status);
        return ci.status;
    }
    auto abort_child = [&] {
        client().terminate_process(ci.proc_obj, st::UNSUCCESSFUL);
        client().release_object(ci.thread_obj);
        client().release_object(ci.proc_obj);
    };
    int pfd = -1, tfd = -1;
    NTSTATUS gs = client().get_sync_fd(ci.proc_obj, pfd);
    if (nt::ok(gs)) gs = client().get_sync_fd(ci.thread_obj, tfd);
    if (!nt::ok(gs) || pfd < 0 || tfd < 0) {
        if (pfd >= 0) ::close(pfd);
        if (tfd >= 0) ::close(tfd);
        if (ci.ready_fd >= 0) ::close(ci.ready_fd);
        abort_child();
        return nt::ok(gs) ? st::UNSUCCESSFUL : gs;
    }
    if (!spawn_child_host(ci.pid, ci.auth, env, env_bytes)) {
        if (ci.ready_fd >= 0) ::close(ci.ready_fd);
        ::close(pfd);
        ::close(tfd);
        abort_child();
        return st::INSUFFICIENT_RESOURCES;
    }
    ProcessStateInfo ps;
    NTSTATUS ws = wait_child_ready(ci.proc_obj, ci.ready_fd, ps);
    if (ci.ready_fd >= 0) ::close(ci.ready_fd);
    if (!nt::ok(ws)) {
        LOG_TRACE("[process] child %llu failed to become ready", (unsigned long long)ci.pid);
        ::close(pfd);
        ::close(tfd);
        abort_child();
        return ws;
    }
    auto p = std::make_shared<Process>();
    p->pid = ci.pid;
    p->parent_pid = process().pid;
    p->image_path = image;
    p->command_line = cmdline;
    p->create_time = ci.create_time;
    p->host_pid = ps.host_pid;
    p->peb = ps.peb;
    p->image_base = ps.image_base;
    p->server_obj = ci.proc_obj;
    p->sync_fd = pfd;
    auto t = std::make_shared<Thread>();
    t->pid = ci.pid;
    t->tid = ci.tid;
    t->server_obj = ci.thread_obj;
    t->sync_fd = tfd;
    auto qi = client().query_thread(ci.thread_obj);
    if (nt::ok(qi.status)) {
        t->pid = qi.pid;
        t->tid = qi.tid;
        t->teb = qi.teb;
        t->start = qi.start;
        t->param = qi.param;
        t->stack_base = qi.stack_base;
        t->stack_alloc = qi.stack_alloc;
        t->create_time = qi.create_time;
        t->suspended.store(qi.suspended);
    }
    u64 file_handle = 0, section_handle = 0;
    std::shared_ptr<SectionImage> target_sec;
    {
        ResolvedPath rp;
        if (nt::ok(resolve_nt_path(image, rp)) && rp.exists) {
            int fd = ::open(rp.host.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                auto f = std::make_shared<File>();
                f->fd = fd;
                f->owns_fd = true;
                f->dev = File::Dev::Disk;
                f->directory = rp.is_dir;
                f->host_path = rp.host;
                f->nt_path = image;
                f->access = 0x12019F;
                f->options = 0x40;
                file_handle = handles().insert(f, 0x12019F, 0);
            }
            NTSTATUS ss;
            target_sec = open_image_section(image, ss);
            if (target_sec && nt::ok(ss)) section_handle = handles().insert(target_sec, 0x1F0007, 0);
        }
    }
    SectionImageInformation si{};
    bool have_si = false;
    if (target_sec) {
        si = image_information(target_sec->img);
        si.TransferAddress = ps.image_base + target_sec->img.entry_rva;
        have_si = true;
    }
    fill_process_attributes(c.arg(10), ci.pid, ci.tid, qi.teb ? qi.teb : t->teb, have_si ? &si : nullptr);
    *gp<u64>(process_out) = handles().insert(p, process_access, handle_attributes(process_attrs));
    *gp<u64>(thread_out) = handles().insert(t, thread_access, handle_attributes(thread_attrs));
    fill_create_info(ci_ptr, ps, file_handle, section_handle);
    LOG_INFO("[process] created pid %llu tid %llu host %llu image %s", (unsigned long long)ci.pid,
             (unsigned long long)ci.tid, (unsigned long long)ps.host_pid, narrow(image).c_str());
    return st::SUCCESS;
}

NTSYS(NtGetCurrentProcessorNumber) { return 0; }
NTSYS(NtGetCurrentProcessorNumberEx) {
    if (c.arg(0)) *gp<u32>(c.arg(0)) = 0;
    return st::SUCCESS;
}

// ---- tokens --------------------------------------------------------------------------------

static const u8 kUserSid[] = {
    1, 5,                          // revision, subauthority count
    0, 0, 0, 0, 0, 5,              // SECURITY_NT_AUTHORITY
    21, 0, 0, 0,                   // SECURITY_NT_NON_UNIQUE
    0x73, 0xA5, 0x90, 0x52,        // 1385281523
    0xD7, 0x4E, 0x9C, 0xB3,        // 3014575127
    0x84, 0x2B, 0xE1, 0x8D,        // 2380912836
    0xE8, 0x03, 0x00, 0x00,        // 1000
};
static const u8 kSystemSid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
static const u8 kIntegritySid[] = {1, 2, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0x20, 0};  // S-1-16-8192 (Medium)


static std::shared_ptr<Token> current_primary_token() {
    static std::shared_ptr<Token> tok = [] {
        auto t = std::make_shared<Token>();
        std::memcpy(t->user_sid, kUserSid, sizeof(kUserSid));
        t->user_sid_len = static_cast<u32>(sizeof(kUserSid));
        return t;
    }();
    return tok;
}

static std::shared_ptr<Token> token_of(u64 h, NTSTATUS& s) {
    s = st::SUCCESS;
    if (h == kCurrentProcessToken || h == kCurrentThreadEffectiveToken) return current_primary_token();
    if (h == kCurrentThreadToken) {
        s = st::NO_TOKEN;
        return nullptr;
    }
    return ref_as<Token>(h, ObjType::Token, s);
}
static NTSTATUS open_token(u64 out, u32 access, u64 attrs, bool system) {
    if (!out) return st::ACCESS_VIOLATION;
    auto t = std::make_shared<Token>();
    const u8* sid = system ? kSystemSid : kUserSid;
    size_t n = sid[1] == 5 ? sizeof(kUserSid) : sizeof(kSystemSid);
    std::memcpy(t->user_sid, sid, n);
    t->user_sid_len = static_cast<u32>(n);
    *gp<u64>(out) = handles().insert(t, access, handle_attributes(attrs));
    return st::SUCCESS;
}

NTSYS(NtOpenProcessToken) {
    if (!is_self_process(c.arg(0))) return st::INVALID_HANDLE;
    return open_token(c.arg(2), c.arg32(1), 0, false);
}
NTSYS(NtOpenProcessTokenEx) {
    if (!is_self_process(c.arg(0))) return st::INVALID_HANDLE;
    return open_token(c.arg(2), c.arg32(1), c.arg(3), false);
}
NTSYS(NtOpenThreadToken) {
    // No impersonation is active on our threads.
    return st::NO_TOKEN;
}
NTSYS(NtOpenThreadTokenEx) {
    return st::NO_TOKEN;
}

static NTSTATUS put_sid_info(u64 buf, u32 len, u32* ret, const u8* sid, size_t sid_len, u32 attrs, bool with_attributes,
                             size_t header) {
    u32 need = static_cast<u32>(header + sid_len);
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    std::memset(gp<void>(buf), 0, header);
    *gp<u64>(buf) = buf + header;
    if (with_attributes) *gp<u32>(buf + 8) = attrs;
    std::memcpy(gp<void>(buf + header), sid, sid_len);
    return st::SUCCESS;
}

NTSYS(NtQueryInformationToken) {
    NTSTATUS s;
    auto tok = token_of(c.arg(0), s);
    if (!tok) return s;
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    switch (cls) {
        case 1:  // TokenUser
            return put_sid_info(buf, len, ret, tok->user_sid, tok->user_sid_len, 0, true, 16);
        case 2: {  // TokenGroups: empty
            if (ret) *ret = 8;
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 8);
            return st::SUCCESS;
        }
        case 3: {  // TokenPrivileges: empty
            if (ret) *ret = 4;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 4:  // TokenOwner
            return put_sid_info(buf, len, ret, kUserSid, sizeof(kUserSid), 0, false, 8);
        case 5:  // TokenPrimaryGroup
            return put_sid_info(buf, len, ret, kUserSid, sizeof(kUserSid), 0, false, 8);
        case 8: return put_fixed<u32>(buf, len, ret, 1);  // TokenType = TokenPrimary
        case 10: {  // TokenStatistics (TOKEN_STATISTICS, 0x38 bytes)
            struct {
                u64 TokenId, AuthenticationId, ExpirationTime;
                u32 TokenType, ImpersonationLevel;
                u32 DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount;
                u64 ModifiedId;
            } st{};
            st.TokenType = 1;
            st.GroupCount = 1;
            st.PrivilegeCount = 0;
            static_assert(sizeof(st) == 0x38);
            return put_fixed(buf, len, ret, st);
        }
        case 12: return put_fixed<u32>(buf, len, ret, 1);  // TokenSessionId
        case 18: return put_fixed<u32>(buf, len, ret, 1);  // TokenElevationTypeDefault
        case 20: return put_fixed<u32>(buf, len, ret, 0);  // TokenElevation
        case 21: return put_fixed<u32>(buf, len, ret, 0);  // TokenHasRestrictions
        case 23: return put_fixed<u32>(buf, len, ret, 0);  // TokenVirtualizationAllowed
        case 24: return put_fixed<u32>(buf, len, ret, 0);  // TokenVirtualizationEnabled
        case 25:  // TokenIntegrityLevel
            return put_sid_info(buf, len, ret, kIntegritySid, sizeof(kIntegritySid), 0x20, true, 16);
        case 26: return put_fixed<u32>(buf, len, ret, 0);  // TokenUIAccess
        case 27: return put_fixed<u32>(buf, len, ret, 1);  // TokenMandatoryPolicy
        case 29: return put_fixed<u32>(buf, len, ret, 0);  // TokenIsAppContainer
        case 30: {  // TokenCapabilities: empty
            if (ret) *ret = 4;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 42: return put_fixed<u32>(buf, len, ret, 0);  // TokenPrivateNameSpace
        case 0x2c: {  // TokenBnoIsolation: isolation disabled
            if (len < 0x120) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x120);
            if (ret) *ret = 0x120;
            return st::SUCCESS;
        }
        case 0x27: return put_fixed<u32>(buf, len, ret, 1);
        case 0x11: return put_fixed<u32>(buf, len, ret, 0);
    }
    LOG_TRACE("[token] NtQueryInformationToken class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtSetInformationToken) { return st::SUCCESS; }

NTSYS(NtAdjustPrivilegesToken) {
    if (c.arg(1) && c.arg32(2) >= 16) *gp<u32>(c.arg(1)) = 0;
    if (c.arg(5)) *gp<u32>(c.arg(5)) = 4;
    if (c.arg(4) && c.arg32(3) >= 4) *gp<u32>(c.arg(4)) = 0;
    return st::SUCCESS;
}

NTSYS(NtDuplicateToken) {
    NTSTATUS s;
    auto tok = token_of(c.arg(0), s);
    if (!tok) return s;
    if (!c.arg(3)) return st::ACCESS_VIOLATION;
    auto copy = std::make_shared<Token>(*tok);
    *gp<u64>(c.arg(3)) = handles().insert(copy, c.arg32(2), 0);
    return st::SUCCESS;
}

NTSYS(NtImpersonateThread) { return st::SUCCESS; }
NTSYS(NtSetThreadExecutionState) {
    if (c.arg(1)) *gp<u32>(c.arg(1)) = *gp<u32>(c.arg(1));
    return st::SUCCESS;
}

}  // namespace nt
