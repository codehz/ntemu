#include "kernel_client.hpp"
#include "typed_call.hpp"

#include <sys/syscall.h>
#include <unistd.h>

#include "host.hpp"
#include "object.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

ProcIds KernelClient::new_process(u64 host_pid, const std::u16string& image_path, const std::u16string& cmdline) {
    auto r = typed_call(wire::NewProcess<true>{wire::HostPid{host_pid},
        wire::HostTid{static_cast<u64>(::syscall(SYS_gettid))}, image_path, cmdline});
    ProcIds out;
    auto& b = r.body;
    out.status = r.status;
    if (!ok(r.status)) return out;
    out.pid = b.ids.pid.value;
    out.tid = b.ids.tid.value;
    out.proc_obj = b.ids.proc_obj.value;
    out.thread_obj = b.ids.thread_obj.value;
    out.auth = b.ids.auth;
    out.session_id = b.session.value;
    out.active_console_id = b.active.value;
    out.authentication_id = b.logon.authentication_id;
    out.desktop = std::move(b.desktop);
    out.logon = std::make_shared<const LogonToken>(b.logon);
    return out;
}

void KernelClient::set_process_image(u64 pid, const std::u16string& image_path, const std::u16string& cmdline) {
    BufOut o;
    o.w64(pid);
    o.wstr(image_path);
    o.wstr(cmdline);
    std::vector<u8> rsp;
    call(Op::SetProcessImage, o.b, rsp);
}

ProcessInfo KernelClient::open_process(u64 pid) {
    BufOut o;
    o.w64(pid);
    std::vector<u8> rsp;
    call(Op::OpenProcess, o.b, rsp);
    BufIn in(rsp);
    ProcessInfo pi;
    pi.status = in.r32();
    if (!ok(pi.status)) return pi;
    pi.objid = in.r64();
    pi.pid = in.r64();
    pi.parent_pid = in.r64();
    pi.session_id = in.r32();
    pi.create_time = in.r64();
    pi.image_path = in.rstr();
    pi.host_pid = in.r64();
    pi.command_line = in.rstr();
    return pi;
}

NTSTATUS KernelClient::query_service_token(u64 proc_obj, LogonToken& data) {
    auto r = typed_call(wire::QueryServiceToken{wire::ObjectId{proc_obj}});
    if (ok(r.status)) data = r.body.logon;
    return r.status;
}

ThreadInfo KernelClient::open_thread(u64 pid, u64 tid) {
    BufOut o;
    o.w64(pid);
    o.w64(tid);
    std::vector<u8> rsp;
    call(Op::OpenThread, o.b, rsp);
    BufIn in(rsp);
    ThreadInfo ti;
    ti.status = in.r32();
    if (!ok(ti.status)) return ti;
    ti.objid = in.r64();
    ti.pid = in.r64();
    ti.tid = in.r64();
    ti.start = in.r64();
    ti.param = in.r64();
    ti.teb = in.r64();
    ti.stack_base = in.r64();
    ti.stack_alloc = in.r64();
    ti.create_time = in.r64();
    ti.exit_status = in.r32();
    ti.exited = in.r8() != 0;
    ti.suspended = in.r8() != 0;
    ti.last = in.r8() != 0;
    return ti;
}

bool KernelClient::terminate_thread(u64 thread_objid, NTSTATUS status) {
    BufOut o;
    o.w64(thread_objid);
    o.w32(status);
    std::vector<u8> rsp;
    call(Op::TerminateThread, o.b, rsp);
    BufIn in(rsp);
    if (!ok(in.r32())) return false;
    return in.r8() != 0;
}

void KernelClient::terminate_process(u64 proc_objid, NTSTATUS status) {
    BufOut o;
    o.w64(proc_objid);
    o.w32(status);
    std::vector<u8> rsp;
    call(Op::TerminateProcess, o.b, rsp);
}

std::vector<ProcessInfo> KernelClient::list_processes() {
    BufOut o;
    std::vector<u8> rsp;
    call(Op::ListProcesses, o.b, rsp);
    BufIn in(rsp);
    std::vector<ProcessInfo> out;
    NTSTATUS s = in.r32();
    if (!ok(s)) return out;
    u32 n = in.r32();
    for (u32 i = 0; i < n && in.ok; ++i) {
        ProcessInfo pi;
        pi.status = st::SUCCESS;
        pi.pid = in.r64();
        pi.parent_pid = in.r64();
        pi.session_id = in.r32();
        pi.create_time = in.r64();
        pi.image_path = in.rstr();
        u32 nt = in.r32();
        for (u32 k = 0; k < nt && in.ok; ++k) pi.threads.push_back(in.r64());
        out.push_back(std::move(pi));
    }
    return out;
}

NTSTATUS KernelClient::process_exit_status(u64 objid, u32& exit_status) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ProcessStatus, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    exit_status = in.r32();
    return s;
}

NTSTATUS KernelClient::attach_factory(u64 pid, u64 auth) {
    BufOut o;
    o.w64(pid);
    o.w64(auth);
    std::vector<u8> rsp;
    call(Op::AttachFactory, o.b, rsp);
    return BufIn(rsp).r32();
}

ThreadInfo KernelClient::create_thread(u64 proc_objid, u64 start, u64 param, u32 flags) {
    BufOut o;
    o.w64(proc_objid);
    o.w64(start);
    o.w64(param);
    o.w32(flags);
    std::vector<u8> rsp;
    call(Op::CreateThread, o.b, rsp);
    BufIn in(rsp);
    ThreadInfo ti;
    ti.status = in.r32();
    if (!ok(ti.status)) return ti;
    ti.tid = in.r64();
    ti.objid = in.r64();
    return ti;
}

AttachInfo KernelClient::attach_thread(u64 pid, u64 auth, u64 tid, u64 host_tid, u64 teb, u64 stack_base,
                                       u64 stack_alloc) {
    BufOut o;
    o.w64(pid);
    o.w64(auth);
    o.w64(tid);
    o.w64(host_tid);
    o.w64(teb);
    o.w64(stack_base);
    o.w64(stack_alloc);
    std::vector<u8> rsp;
    call(Op::AttachThread, o.b, rsp);
    BufIn in(rsp);
    AttachInfo ai;
    ai.status = in.r32();
    if (!ok(ai.status)) return ai;
    ai.exited = in.r8() != 0;
    ai.exit_status = in.r32();
    return ai;
}

ThreadInfo KernelClient::query_thread(u64 objid) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::QueryThread, o.b, rsp);
    BufIn in(rsp);
    ThreadInfo ti;
    ti.status = in.r32();
    if (!ok(ti.status)) return ti;
    ti.objid = in.r64();
    ti.pid = in.r64();
    ti.tid = in.r64();
    ti.start = in.r64();
    ti.param = in.r64();
    ti.teb = in.r64();
    ti.stack_base = in.r64();
    ti.stack_alloc = in.r64();
    ti.create_time = in.r64();
    ti.exit_status = in.r32();
    ti.exited = in.r8() != 0;
    ti.suspended = in.r8() != 0;
    ti.last = in.r8() != 0;
    return ti;
}

NTSTATUS KernelClient::set_thread_suspended(u64 objid, bool suspended, bool* prev) {
    BufOut o;
    o.w64(objid);
    o.w8(suspended ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::SetThreadSuspended, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (prev) *prev = in.r8() != 0;
    return s;
}

NTSTATUS KernelClient::set_thread_info(u64 objid, u64 teb, u64 stack_base, u64 stack_alloc, int* gate_fd) {
    if (gate_fd) *gate_fd = -1;
    BufOut o;
    o.w64(objid);
    o.w64(teb);
    o.w64(stack_base);
    o.w64(stack_alloc);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::SetThreadInfo, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!nt::ok(s)) {
        if (rfd >= 0) ::close(rfd);
        return s;
    }
    if (gate_fd) *gate_fd = rfd;
    else if (rfd >= 0) ::close(rfd);
    return s;
}

CreateProcessInfo KernelClient::create_process(const std::u16string& image_path, const std::u16string& cmdline,
                                               const std::u16string& cwd, const std::u16string& desktop, u32 flags,
                                               const std::vector<InheritedHandle>& inherited,
                                               const std::string& console_sock, u64 std_in, u64 std_out, u64 std_err,
                                               u32 console_flags, u32 console_group, const ChildFilter* filter, ServicePrimary primary) {
    wire::CreateProcess<true> request{image_path, cmdline, cwd, desktop, flags, inherited,
        {console_sock, wire::Handle{std_in}, wire::Handle{std_out}, wire::Handle{std_err}, console_flags, console_group}, {}};
    if (filter) request.filter = *filter;
    request.primary = primary;
    request.default_dacl = filter ? filter->default_dacl : current_primary_token()->snapshot().default_dacl;
    auto r = typed_call(request);
    CreateProcessInfo out;
    auto& b = r.body;
    out.status = r.status;
    if (!ok(r.status)) return out;
    out.pid = b.ids.pid.value;
    out.tid = b.ids.tid.value;
    out.proc_obj = b.ids.proc_obj.value;
    out.thread_obj = b.ids.thread_obj.value;
    out.auth = b.ids.auth;
    out.session_id = b.session.value;
    out.create_time = b.create_time;
    out.ready_fd = r.fd;
    return out;
}

NTSTATUS KernelClient::bootstrap(const std::u16string& name, u64& generation, int& fd) {
    BufOut out;
    out.wstr(name);
    out.w64(generation);
    std::vector<u8> rsp;
    call(Op::Bootstrap, out.b, rsp, -1, &fd);
    BufIn in(rsp);
    auto s = in.r32();
    if (s == st::PENDING) generation = in.r64();
    return s;
}

u32 KernelClient::live_endpoints() {
    std::vector<u8> rsp;
    call(Op::LiveEndpoints, {}, rsp);
    BufIn in(rsp);
    return in.r32() == st::SUCCESS ? in.r32() : 0;
}

NTSTATUS KernelClient::watch_endpoints(std::span<EndpointState> states, bool& drain, int& fd) {
    fd = -1;
    if (states.size() != std::size(endpoints)) return st::INVALID_PARAMETER;
    std::vector<u8> rsp;
    call(Op::WatchEndpoints, {}, rsp, -1, &fd);
    BufIn in(rsp);
    auto status = in.r32();
    if (status != st::SUCCESS || fd < 0 || in.n != 2 * sizeof(u32) + states.size() * (sizeof(u32) + sizeof(u64))) {
        if (fd >= 0) ::close(fd);
        fd = -1;
        return in.ok && status != st::SUCCESS ? status : st::UNSUCCESSFUL;
    }
    drain = in.r32() != 0;
    for (auto& state : states) state = {in.r32(), in.r64()};
    return st::SUCCESS;
}

NTSTATUS KernelClient::launch_service(const std::u16string& name, const std::u16string& image,
                                      const std::u16string& args, u32 account, u32 sid_type, u32& pid, int& fd,
                                      std::span<const std::u16string> extra_sids) {
    pid = 0;
    fd = -1;
    if (name.empty() || name.size() > 256 || name.find(u'\0') != name.npos || image.size() > 32764 ||
        args.find(u'\0') != args.npos || image.size() + args.size() > 32763 ||
        extra_sids.size() > kMaxExtraServiceSids || (!extra_sids.empty() && sid_type != 1) ||
        (account != 18 && account != 19 && account != 20))
        return st::INVALID_PARAMETER;
    BufOut out;
    out.wstr(name);
    out.wstr(image);
    out.wstr(args);
    out.w32(account);
    out.w32(sid_type);
    out.w32(extra_sids.size());
    for (const auto& extra : extra_sids) {
        if (extra.empty() || extra.size() > 256 || extra.find(u'\0') != extra.npos) return st::INVALID_PARAMETER;
        out.wstr(extra);
    }
    std::vector<u8> rsp;
    call(Op::LaunchService, out.b, rsp, -1, &fd);
    BufIn in(rsp);
    auto status = in.r32();
    if (status == st::SUCCESS && fd >= 0 && in.n == 2 * sizeof(u32)) {
        pid = in.r32();
        if (pid) return st::SUCCESS;
    }
    if (fd >= 0) ::close(fd);
    fd = -1;
    return in.ok && status != st::SUCCESS ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::terminate_service(u32 pid) {
    BufOut out;
    out.w32(pid);
    std::vector<u8> rsp;
    call(Op::TerminateService, out.b, rsp);
    return rsp.size() == sizeof(u32) ? BufIn(rsp).r32() : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::publish_host(u32 mask) {
    BufOut out;
    out.w32(mask);
    std::vector<u8> rsp;
    call(Op::PublishHost, out.b, rsp);
    return BufIn(rsp).r32();
}

NTSTATUS KernelClient::publish_service_state(u64 name, u32 mask) {
    if ((name >> 32) != proto::kServiceStateTag || !(name & 0xffffffffull) || !mask || (mask & ~0x3ffu))
        return st::INVALID_PARAMETER;
    BufOut out;
    out.w64(name);
    out.w32(mask);
    std::vector<u8> rsp;
    call(Op::PublishServiceState, out.b, rsp);
    return rsp.size() == sizeof(u32) ? BufIn(rsp).r32() : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::query_service_state(u64 name, u32& stamp, u32& mask, int event_fd) {
    if ((name >> 32) != proto::kServiceStateTag || !(name & 0xffffffffull)) return st::INVALID_PARAMETER;
    BufOut out;
    out.w64(name);
    std::vector<u8> rsp;
    call(Op::QueryServiceState, out.b, rsp, event_fd >= 0 ? event_fd : -1);
    BufIn in(rsp);
    auto status = in.r32();
    if (!in.ok || !ok(status)) return in.ok && in.at == in.n ? status : st::UNSUCCESSFUL;
    if (in.n - in.at != 2 * sizeof(u32)) return st::UNSUCCESSFUL;
    stamp = in.r32();
    mask = in.r32();
    return in.ok ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::unwatch_service_state(u64 name) {
    if ((name >> 32) != proto::kServiceStateTag || !(name & 0xffffffffull)) return st::INVALID_PARAMETER;
    BufOut out;
    out.w64(name);
    std::vector<u8> rsp;
    call(Op::UnwatchServiceState, out.b, rsp);
    return rsp.size() == sizeof(u32) ? BufIn(rsp).r32() : st::UNSUCCESSFUL;
}

AttachProcessInfo KernelClient::attach_process(u64 pid, u64 auth, const std::string& kind) {
    auto r = typed_call(wire::AttachProcess<true>{wire::Pid{pid}, auth, wire::HostPid{static_cast<u64>(::getpid())},
        wire::HostTid{static_cast<u64>(::syscall(SYS_gettid))}, kind});
    AttachProcessInfo out;
    auto& b = r.body;
    out.status = r.status;
    if (!ok(r.status)) return out;
    out.pid = b.ids.pid.value;
    out.tid = b.ids.tid.value;
    out.proc_obj = b.ids.proc_obj.value;
    out.thread_obj = b.ids.thread_obj.value;
    out.auth = b.ids.auth;
    out.session_id = b.session.value;
    out.parent_pid = b.parent.value;
    out.active_console_id = b.active.value;
    out.authentication_id = b.authentication_id;
    out.create_time = b.create_time;
    out.image_path = std::move(b.image);
    out.cmdline = std::move(b.cmdline);
    out.cwd = std::move(b.cwd);
    out.desktop = std::move(b.desktop);
    out.suspended = b.suspended;
    out.inherited = std::move(b.inherited);
    out.console_sock = std::move(b.console.socket);
    out.std_handle[0] = b.console.input.value;
    out.std_handle[1] = b.console.output.value;
    out.std_handle[2] = b.console.error.value;
    out.console_flags = b.console.flags;
    out.console_group = b.console.group;
    out.local_system = b.local_system;
    out.managed_service = b.managed_service;
    out.account = b.account;
    if (b.has_logon) out.logon = std::make_shared<const LogonToken>(b.logon);
    out.default_dacl = std::move(b.default_dacl);
    return out;
}

NTSTATUS KernelClient::set_process_ready(u64 proc_obj, u64 peb, u64 image_base, u64 pp, u64 arena_base,
                                         u64 arena_size) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(peb);
    o.w64(image_base);
    o.w64(pp);
    o.w64(arena_base);
    o.w64(arena_size);
    std::vector<u8> rsp;
    call(Op::SetProcessReady, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

ProcessStateInfo KernelClient::process_state(u64 proc_obj) {
    BufOut o;
    o.w64(proc_obj);
    std::vector<u8> rsp;
    call(Op::ProcessState, o.b, rsp);
    BufIn in(rsp);
    ProcessStateInfo ps;
    ps.status = in.r32();
    if (!ok(ps.status)) return ps;
    ps.exit_status = in.r32();
    ps.host_pid = in.r64();
    ps.peb = in.r64();
    ps.image_base = in.r64();
    ps.pp = in.r64();
    ps.ready = in.r8() != 0;
    ps.exited = in.r8() != 0;
    ps.arena_base = in.r64();
    ps.arena_size = in.r64();
    return ps;
}

}  // namespace nt
