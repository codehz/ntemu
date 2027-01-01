#include "abi/environment.hpp"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <utility>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "ipc.hpp"
#include "image.hpp"
#include "log.hpp"
#include "object.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "query_info.hpp"

namespace nt {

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
    if (c.arg32(1) == 5) {  // ThreadImpersonationToken
        if (c.arg32(3) != sizeof(u64)) return st::INFO_LENGTH_MISMATCH;
        if (!c.arg(2)) return st::ACCESS_VIOLATION;
        if (th->pid != process().pid) return st::NOT_SUPPORTED;
        HandleEntry e;
        if (c.arg(0) != kCurrentThread) {
            if (!handles().entry(c.arg(0), e) || e.obj != th) return st::INVALID_HANDLE;
            if (!(e.access & 0x80)) return st::ACCESS_DENIED;
        }
        std::shared_ptr<Token> tok;
        if (u64 h = *gp<u64>(c.arg(2))) {
            if (!handles().entry(h, e)) return st::INVALID_HANDLE;
            if (e.obj->type != ObjType::Token) return st::OBJECT_TYPE_MISMATCH;
            if (!(e.access & 4)) return st::ACCESS_DENIED;
            tok = std::static_pointer_cast<Token>(e.obj);
            if (tok->kind != 2) return 0xc00000a8; // STATUS_BAD_TOKEN_TYPE
        }
        th->impersonation.store(std::move(tok));
        return st::SUCCESS;
    }
    if (c.arg32(1) == 10) {  // ThreadZeroTlsCell
        u32 i = *gp<u32>(c.arg(2));
        if (th->teb) {
            u64 cells = th->teb + teb::TlsSlots;
            if (i >= 64) {
                cells = *gp<u64>(th->teb + teb::TlsExpansionSlots);
                if (cells) cells -= 64 * 8;
            }
            if (cells) *gp<u64>(cells + u64(i) * 8) = 0;
        }
    }
    return st::SUCCESS;
}

static NTSTATUS open_thread_handle(u64 handle_out, u32 access, u64 attrs, u64 pid, u64 tid) {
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

NTSYS(NtOpenThread) {
    auto cid = c.arg(3);
    if (!cid) return st::OBJECT_NAME_NOT_FOUND;
    if (!AddressSpace::get().readable(cid, 16) || !AddressSpace::get().writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    return open_thread_handle(c.arg(0), c.arg32(1), c.arg(2), *gp<u64>(cid), *gp<u64>(cid + 8));
}

NTSYS(NtAlpcOpenSenderThread) {
    if (c.arg32(3)) return st::NOT_SUPPORTED;
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(1), ObjType::Port, s);
    if (!port) return s;
    if (!AddressSpace::get().readable(c.arg(2), sizeof(PortMessage)) ||
        !AddressSpace::get().writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    auto msg = *gp<PortMessage>(c.arg(2));
    Ipc io;
    io.action = IpcAction::IdentifySender;
    io.port = port->server_obj;
    io.id = msg.id;
    io.context = msg.pid;
    io.flags = 2;
    io.access = c.arg32(4);
    int fd = -1;
    s = client().ipc(io, fd);
    if (!ok(s)) return s;
    if (msg.tid != io.context) return st::ACCESS_DENIED;
    return open_thread_handle(c.arg(0), io.access, c.arg(5), msg.pid, msg.tid);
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

NTSTATUS create_guest_thread(u64 start, u64 param, u32 flags, u64 reserve, u64 commit, std::shared_ptr<Thread>& th) {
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
    if (!commit) commit = exe_image().img.stack_commit;
    NTSTATUS rs = setup_thread_memory(th.get(), reserve, commit);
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
    NTSTATUS s = create_guest_thread(c.arg(4), c.arg(5), c.arg32(6), c.arg(9), c.arg(8), th);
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

NTSYS(NtSetThreadExecutionState) {
    if (c.arg(1)) *gp<u32>(c.arg(1)) = *gp<u32>(c.arg(1));
    return st::SUCCESS;
}

}  // namespace nt
