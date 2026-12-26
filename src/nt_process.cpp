// Process and thread services: information, contexts, termination, tokens.
#include <sched.h>
#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "log.hpp"
#include "object.hpp"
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
        if (c.arg32(1) == 0) {
            auto p = std::static_pointer_cast<Process>(o);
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
            return put_fixed(c.arg(2), c.arg32(3), out_ptr<u32>(c.arg(4)), pbi);
        }
        return st::INVALID_HANDLE;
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
    p->server_obj = pi.objid;
    *gp<u64>(handle_out) = handles().insert(p, access, handle_attributes(attrs));
    return st::SUCCESS;
}

// ---- contexts and exceptions -----------------------------------------------------------------

NTSYS(NtContinue) {
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(0)), sizeof(ctx));
    apply_context(c, ctx);
    return st::SUCCESS;
}

NTSYS(NtContinueEx) {
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(0)), sizeof(ctx));
    u64 arg = c.arg(1);
    // A small value is a BOOLEAN TestAlert; otherwise a KCONTINUE_ARGUMENT {Flags}.
    (void)arg;
    apply_context(c, ctx);
    return st::SUCCESS;
}

NTSYS(NtGetContextThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    u64 out = c.arg(1);
    if (!out) return st::ACCESS_VIOLATION;
    Context cur;
    context_from_uc(c.uc, cur);
    u32 flags = *gp<u32>(out);
    cur.ContextFlags = flags;
    if (th.get() == t_self) cur.Rax = st::SUCCESS;
    std::memcpy(gp<void>(out), &cur, sizeof(cur));
    return st::SUCCESS;
}

NTSYS(NtSetContextThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(1)), sizeof(ctx));
    if (th.get() == t_self) {
        apply_context(c, ctx);
        return st::SUCCESS;
    }
    LOG_TRACE("[thread] NtSetContextThread on another thread not supported");
    return st::NOT_SUPPORTED;
}

NTSYS(NtRaiseException) {
    LOG_WARN("[exception] NtRaiseException 0x%x", *gp<u32>(c.arg(0)));
    return st::NOT_IMPLEMENTED;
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
    if (th.get() == t_self) exit_current_thread(status);
    if (!th->server_obj) return st::INVALID_HANDLE;
    client().terminate_thread(th->server_obj, status);
    return st::SUCCESS;
}

NTSYS(NtCreateThreadEx) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u64 process_handle = c.arg(3);
    u64 start = c.arg(4);
    u64 param = c.arg(5);
    u32 flags = c.arg32(6);
    if (!handle_out) return st::ACCESS_VIOLATION;
    if (process_handle != kCurrentProcess) {
        auto po = handles().get(process_handle);
        if (!po || po->type != ObjType::Process) return st::INVALID_HANDLE;
        if (po.get() != &process()) return st::NOT_SUPPORTED;
    }
    auto ti = client().create_thread(process().server_obj, start, param, flags);
    if (!nt::ok(ti.status)) return ti.status;
    auto th = std::make_shared<Thread>();
    th->pid = process().pid;
    th->tid = ti.tid;
    th->server_obj = ti.objid;
    th->start = start;
    th->param = param;
    th->suspended.store((flags & 1) != 0);
    u64 reserve = c.arg(9);
    if (!reserve) reserve = exe_image().img.stack_reserve;
    if (!reserve) reserve = 1u << 20;
    NTSTATUS rs = setup_thread_memory(th.get(), reserve);
    if (!nt::ok(rs)) {
        client().terminate_thread(th->server_obj, rs);
        return rs;
    }
    client().set_thread_info(th->server_obj, th->teb, th->stack_base, th->stack_alloc);
    {
        std::lock_guard lk(process().threads_mu);
        process().local_threads[th->tid] = th;
    }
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
    {
        std::lock_guard lk(th->gate_mu);
        th->suspended.store(false);
        th->gate_cv.notify_all();
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1u : 0u;
    return st::SUCCESS;
}

NTSYS(NtSuspendThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    bool prev;
    {
        std::lock_guard lk(th->gate_mu);
        prev = th->suspended.exchange(true);
    }
    if (th->server_obj) {
        NTSTATUS rs = client().set_thread_suspended(th->server_obj, true, nullptr);
        if (!nt::ok(rs)) return rs;
    }
    if (c.arg(1)) *gp<u32>(c.arg(1)) = prev ? 1u : 0u;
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
    return open_token(c.arg(3), c.arg32(1), 0, false);
}
NTSYS(NtOpenThreadTokenEx) {
    return open_token(c.arg(4), c.arg32(1), c.arg(3), false);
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
    auto tok = ref_as<Token>(c.arg(0), ObjType::Token, s);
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
        case 10: {  // TokenStatistics
            struct {
                u64 TokenId, AuthenticationId, ExpirationTime, TokenType, ImpersonationLevel;
                u32 DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount;
                u64 ModifiedId;
            } st{};
            st.TokenType = 1;
            st.GroupCount = 1;
            st.PrivilegeCount = 0;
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
    auto tok = ref_as<Token>(c.arg(0), ObjType::Token, s);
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
