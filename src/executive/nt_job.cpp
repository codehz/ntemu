#include "abi/environment.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include <cstring>

namespace nt {
namespace {
NTSTATUS invoke(JobAction action, u64 id, u64 arg, u64 value, const std::u16string& name,
                std::vector<u8>& response, u32 flags = 0, u64 extended = 0) {
    proto::BufOut out;
    out.w32(static_cast<u32>(action));
    out.w64(id);
    out.w64(arg);
    out.w64(value);
    out.wstr(name);
    if (action == JobAction::Create || action == JobAction::Open) out.w32(flags);
    if (action == JobAction::Limits) {
        out.w64(extended ? *gp<u64>(extended + 112) : 0);
        out.w64(extended ? *gp<u64>(extended + 120) : 0);
    }
    client().job_control(out, response);
    return proto::BufIn(response).r32();
}

NTSTATUS open_job(Call& c, JobAction action) {
    if (!AddressSpace::get().writable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    std::u16string name;
    auto s = namespace_path(c.arg(2), name);
    if (!ok(s)) return s;
    auto attrs = handle_attributes(c.arg(2));
    std::vector<u8> rsp;
    s = invoke(action, 0, 0, 0, name, rsp, attrs);
    if (!ok(s)) return s;
    proto::BufIn in(rsp);
    in.r32();
    auto job = std::make_shared<Object>(ObjType::Job);
    job->server_obj = in.r64();
    job->name = in.rstr();
    *gp<u64>(c.arg(0)) = handles().insert(job, c.arg32(1), attrs);
    return s;
}

NTSTATUS control(u64 h, u32 access, JobAction action, u64 arg, u64 value = 0,
                 std::vector<u8>* result = nullptr, u64 extended = 0) {
    HandleEntry e;
    u64 id = 0;
    if (h || action != JobAction::Contains) {
        if (!handles().entry(h, e)) return st::INVALID_HANDLE;
        if (e.obj->type != ObjType::Job) return st::OBJECT_TYPE_MISMATCH;
        if (!(e.access & (access | 0x10000000))) return st::ACCESS_DENIED;
        id = e.obj->server_obj;
    }
    std::vector<u8> response;
    return invoke(action, id, arg, value, {}, result ? *result : response, 0, extended);
}

NTSTATUS membership(u64 h, u64 process_handle, JobAction action) {
    u64 target = process().server_obj;
    if (process_handle != kCurrentProcess) {
        HandleEntry e;
        if (!handles().entry(process_handle, e)) return st::INVALID_HANDLE;
        if (e.obj->type != ObjType::Process) return st::OBJECT_TYPE_MISMATCH;
        if (!(e.access & 0x10000000) && (action == JobAction::Assign ? (e.access & 0x101) != 0x101
                                                                  : !(e.access & 0x1400))) return st::ACCESS_DENIED;
        target = e.obj->server_obj;
    }
    auto status = control(h, action == JobAction::Assign ? 1 : 4, action, target);
    if (ok(status) && action == JobAction::Assign && target == process().server_obj)
        __atomic_fetch_or(gp<u32>(process().peb + peb::CrossProcessFlags), 1u, __ATOMIC_RELEASE);
    return status;
}
}  // namespace

NTSYS(NtCreateJobObject) { return open_job(c, JobAction::Create); }
NTSYS(NtOpenJobObject) { return open_job(c, JobAction::Open); }
NTSYS(NtAssignProcessToJobObject) { return membership(c.arg(0), c.arg(1), JobAction::Assign); }
NTSYS(NtIsProcessInJob) { return membership(c.arg(1), c.arg(0), JobAction::Contains); }
NTSYS(NtTerminateJobObject) { return control(c.arg(0), 8, JobAction::Terminate, c.arg32(1)); }

NTSYS(NtSetInformationJobObject) {
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 size = cls == 7 ? 16 : cls == 2 ? 64 : cls == 9 ? 144 : 0;
    if (!size) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != size) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(buf, size)) return st::ACCESS_VIOLATION;
    if (cls == 7) {
        NTSTATUS s;
        auto port = ref_as<Object>(*gp<u64>(buf + 8), ObjType::IoCompletion, s);
        if (!port) return s;
        return control(c.arg(0), 2, JobAction::Associate, port->server_obj, *gp<u64>(buf));
    }
    return control(c.arg(0), 2, JobAction::Limits, *gp<u32>(buf + 16), *gp<u32>(buf + 40),
                   nullptr, cls == 9 ? buf : 0);
}

NTSYS(NtQueryInformationJobObject) {
    u32 cls = c.arg32(1), len = c.arg32(3);
    u64 buf = c.arg(2), ret = c.arg(4);
    u32 size = cls == 1 ? 48 : cls == 2 ? 64 : cls == 3 ? 8 : cls == 9 ? 144 : 0;
    if (!size) return st::INVALID_INFO_CLASS;
    if (len < size) return st::INFO_LENGTH_MISMATCH;
    auto& as = AddressSpace::get();
    if (!as.writable(buf, len) || (ret && !as.writable(ret, 4))) return st::ACCESS_VIOLATION;
    std::vector<u8> rsp;
    auto s = control(c.arg(0), 4, JobAction::Query, cls, 0, &rsp);
    if (!ok(s)) return s;
    proto::BufIn in(rsp);
    in.r32();
    u32 total = in.r32(), active = in.r32(), flags = in.r32(), limit = in.r32();
    std::memset(gp<void>(buf), 0, size);
    if (cls == 1) {
        *gp<u32>(buf + 36) = total;
        *gp<u32>(buf + 40) = active;
    } else if (cls == 3) {
        *gp<u32>(buf) = active;
        while (in.at < in.n && len - size >= 8) {
            *gp<u64>(buf + size) = in.r64();
            size += 8;
        }
        *gp<u32>(buf + 4) = (size - 8) / 8;
        if ((size - 8) / 8 < active) s = st::BUFFER_OVERFLOW;
    } else {
        *gp<u32>(buf + 16) = flags;
        *gp<u32>(buf + 40) = limit;
        if (cls == 9) {
            for (u32 offset = 112; offset < 144; offset += 8) *gp<u64>(buf + offset) = in.r64();
        }
    }
    if (ret) *gp<u32>(ret) = size;
    return s;
}
}  // namespace nt
