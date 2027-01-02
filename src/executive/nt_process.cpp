#include "abi/environment.hpp"
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "ipc.hpp"
#include "image.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "process_internal.hpp"
#include "query_info.hpp"

namespace nt {

static NTSTATUS console_host(const Process& p, u64 buf, u32 len, u32* ret) {
    u64 pid = 0;
    auto status = client().console_host_pid(p.server_obj, pid);
    return ok(status) ? put_fixed(buf, len, ret, pid) : status;
}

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
            case 0x18: return put_fixed<u32>(buf, len, ret, p->session_id);
            case 0x1A: return put_fixed<u64>(buf, len, ret, 0);  // ProcessWow64Information
            case 0x1B: return put_ustring_info(buf, len, ret, device_path(p->image_path));  // ProcessImageFileName
            case 0x2B: {  // ProcessImageFileNameWin32
                std::u16string dos = p->image_path;
                if (dos.rfind(u"\\??\\", 0) == 0) dos = dos.substr(4);
                return put_ustring_info(buf, len, ret, dos);
            }
            case 0x31: return console_host(*p, buf, len, ret);
            case 0x3C: return put_ustring_info(buf, len, ret, p->command_line);  // ProcessCommandLineInformation
            case 0x3D: return put_fixed<u8>(buf, len, ret, 0); // ProcessProtectionInformation: unprotected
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
        case 1: {  // ProcessQuotaLimits (QUOTA_LIMITS)
            // GlobalMemoryStatusEx caps the system commit limit at PagefileLimit
            // in pages. No per-process pagefile quota is configured.
            struct {
                u64 paged_pool, nonpaged_pool, minimum_ws, maximum_ws, pagefile, time;
            } limits{UINT64_MAX, UINT64_MAX, 0, UINT64_MAX, UINT64_MAX, UINT64_MAX};
            return put_fixed(buf, len, ret, limits);
        }
        case 2: {  // ProcessIoCounters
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
        case 0x18: return put_fixed<u32>(buf, len, ret, p.session_id);  // ProcessSessionInformation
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
        case 0x31: return console_host(p, buf, len, ret);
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
            u64 pp = *gp<u64>(p.peb + peb::ProcessParameters);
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
    auto& vm = AddressSpace::get();
    if (!vm.writable(buf, len)) return st::ACCESS_VIOLATION;
    u32 op = *gp<u32>(buf + 4);
    u32 count = *gp<u32>(buf + 8);
    if (count > (len - 16) / 24) return st::INFO_LENGTH_MISMATCH;
    u32 index = *gp<u32>(buf + 12);
    if (op > 1) return st::INVALID_PARAMETER;
    u32 used = 0;
    // The loader supplies one replacement per initialized thread. Entries
    // left unconsumed are freed and deducted from its TLS thread count.
    std::lock_guard lock(process().threads_mu);
    for (const auto& [tid, th] : process().local_threads) {
        if (used == count) break;
        if (!th->teb) continue;
        u64 teb = th->teb;
        u64 vec = *gp<u64>(teb + teb::ThreadLocalStoragePointer);
        if (!vec) continue;
        u64 e = buf + 16 + 24ull * used++;
        u64 fresh = *gp<u64>(e + 8);
        if (op == 0 && !vm.writable(vec + 8ull * index, 8)) return st::ACCESS_VIOLATION;
        if (op && index && (!vm.readable(vec, 8ull * index) || !vm.writable(fresh, 8ull * index)))
            return st::ACCESS_VIOLATION;
        if (op == 0) {
            *gp<u64>(e + 8) = std::exchange(gp<u64>(vec)[index], fresh);
        } else {
            std::memcpy(gp<void>(fresh), gp<void>(vec), 8ull * index);
            __atomic_store_n(gp<u64>(teb + teb::ThreadLocalStoragePointer), fresh, __ATOMIC_RELEASE);
            *gp<u64>(e + 8) = (vec == teb + teb::ThreadLocalStoragePointer) ? 0 : vec;
        }
        *gp<u64>(e + 16) = tid;
        *gp<u32>(e) = 2;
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

static NTSTATUS open_process_handle(u64 handle_out, u32 access, u64 attrs, u64 pid) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(handle_out, sizeof(u64)) || (attrs && !vm.readable(attrs, sizeof(ObjectAttributes))))
        return st::ACCESS_VIOLATION;
    auto pi = client().open_process(pid);
    if (!nt::ok(pi.status)) return st::OBJECT_NAME_NOT_FOUND;
    // Resolve MAXIMUM_ALLOWED before the resulting slot is consulted for
    // PROCESS_QUERY_LIMITED_INFORMATION by NtOpenProcessToken.
    if (access & 0x02000000) access = (access & ~0x02000000u) | 0x1000;
    if (pid == process().pid) {
        *gp<u64>(handle_out) = handles().insert(process_ref(), access, handle_attributes(attrs));
        return st::SUCCESS;
    }
    auto p = std::make_shared<Process>();
    p->pid = pi.pid;
    p->session_id = pi.session_id;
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

NTSYS(NtOpenProcess) {
    u64 cid = c.arg(3);
    if (cid && !AddressSpace::get().readable(cid, sizeof(u64))) return st::ACCESS_VIOLATION;
    return open_process_handle(c.arg(0), c.arg32(1), c.arg(2), cid ? *gp<u64>(cid) : process().pid);
}

NTSYS(NtAlpcOpenSenderProcess) {
    if (c.arg32(3)) return st::NOT_SUPPORTED;
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(1), ObjType::Port, s);
    if (!port) return s;
    if (!AddressSpace::get().readable(c.arg(2), sizeof(PortMessage))) return st::ACCESS_VIOLATION;
    auto msg = *gp<PortMessage>(c.arg(2));
    Ipc io;
    io.action = IpcAction::IdentifySender;
    io.port = port->server_obj;
    io.id = msg.id;
    io.context = msg.pid;
    io.flags = 1; // open process, not impersonate
    io.access = c.arg32(4);
    int fd = -1;
    s = client().ipc(io, fd);
    if (!ok(s)) return s;
    return open_process_handle(c.arg(0), io.access, c.arg(5), io.context);
}

// ---- termination ----------------------------------------------------------------------------

NTSYS(NtTerminateProcess) {
    u64 h = c.arg(0);
    u32 status = c.arg32(1);
    if (h == 0) {
        // RtlExitUserProcess stops peer threads before running DLL detach.
        // Letting TLS/HTTP workers continue races the loader's heap teardown.
        std::vector<std::shared_ptr<Thread>> peers;
        {
            std::lock_guard lock(process().threads_mu);
            for (const auto& [tid, th] : process().local_threads)
                if (th.get() != t_self && th->server_obj) peers.push_back(th);
        }
        for (auto& th : peers) {
            client().terminate_thread(th->server_obj, status);
            th->close_alerts();
        }
        return st::SUCCESS;
    }
    std::shared_ptr<Object> o;
    if (h == kCurrentProcess) {
        o = process_ref();
    } else {
        HandleEntry entry;
        if (!handles().entry(h, entry) || entry.obj->type != ObjType::Process) return st::INVALID_HANDLE;
        if (!(entry.access & 1)) return st::ACCESS_DENIED; // PROCESS_TERMINATE
        o = entry.obj;
    }
    if (o.get() == &process()) exit_process(status);
    if (!o->server_obj) return st::INVALID_HANDLE;
    return client().terminate_process(o->server_obj, status);
}

NTSYS(NtGetCurrentProcessorNumber) { return 0; }
NTSYS(NtGetCurrentProcessorNumberEx) {
    if (c.arg(0)) *gp<u32>(c.arg(0)) = 0;
    return st::SUCCESS;
}

}  // namespace nt
