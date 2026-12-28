#include "kernel_client.hpp"

#include <sys/syscall.h>
#include <unistd.h>

#include "host.hpp"
#include "object.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

ProcIds KernelClient::new_process(u64 host_pid, const std::u16string& image_path, const std::u16string& cmdline) {
    BufOut o;
    o.w64(host_pid);
    o.w64(static_cast<u64>(::syscall(SYS_gettid)));
    o.wstr(image_path);
    o.wstr(cmdline);
    std::vector<u8> rsp;
    call(Op::NewProcess, o.b, rsp);
    BufIn in(rsp);
    ProcIds ids;
    ids.status = in.r32();
    if (!ok(ids.status)) return ids;
    ids.pid = in.r64();
    ids.tid = in.r64();
    ids.proc_obj = in.r64();
    ids.thread_obj = in.r64();
    ids.auth = in.r64();
    ids.session_id = in.r32();
    ids.active_console_id = in.r32();
    ids.desktop = in.rstr();
    return ids;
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
                                               u32 console_flags, u32 console_group) {
    BufOut o;
    o.wstr(image_path);
    o.wstr(cmdline);
    o.wstr(cwd);
    o.wstr(desktop);
    o.w32(flags);
    o.w32(static_cast<u32>(inherited.size()));
    for (auto& h : inherited) {
        o.w64(h.handle);
        o.w64(h.objid);
        o.w32(h.access);
        o.w32(h.attributes);
        o.w8(h.kind);
        o.w8(h.con_kind);
        o.wbytes(h.console_sock);
    }
    o.wbytes(console_sock);
    o.w64(std_in);
    o.w64(std_out);
    o.w64(std_err);
    o.w32(console_flags);
    o.w32(console_group);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::CreateProcess, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    CreateProcessInfo ci;
    ci.status = in.r32();
    if (!ok(ci.status)) {
        if (rfd >= 0) ::close(rfd);
        return ci;
    }
    ci.pid = in.r64();
    ci.tid = in.r64();
    ci.proc_obj = in.r64();
    ci.thread_obj = in.r64();
    ci.auth = in.r64();
    ci.create_time = in.r64();
    ci.session_id = in.r32();
    ci.ready_fd = rfd;
    return ci;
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

NTSTATUS KernelClient::register_proxy(const ProxyConfig& cfg) {
    BufOut out;
    for (auto v : {&cfg.http, &cfg.https, &cfg.all, &cfg.bypass}) out.wbytes(*v);
    std::vector<u8> rsp;
    call(Op::RegisterProxy, out.b, rsp);
    return BufIn(rsp).r32();
}

bool KernelClient::read_proxy(u64 caller, ProxyConfig& cfg) {
    BufOut out;
    out.w64(caller);
    std::vector<u8> rsp;
    call(Op::ReadProxy, out.b, rsp);
    BufIn in(rsp);
    if (in.r32() != st::SUCCESS) return false;
    cfg = {in.rbytes(), in.rbytes(), in.rbytes(), in.rbytes()};
    return in.ok;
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

NTSTATUS KernelClient::launch_service(const std::u16string& image, u32& pid, int& fd) {
    pid = 0;
    fd = -1;
    if (image.size() > 32764) return st::INVALID_PARAMETER;
    BufOut out;
    out.wstr(image);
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

AttachProcessInfo KernelClient::attach_process(u64 pid, u64 auth, const std::string& kind) {
    BufOut o;
    o.w64(pid);
    o.w64(auth);
    o.w64(static_cast<u64>(::getpid()));
    o.w64(static_cast<u64>(::syscall(SYS_gettid)));
    std::vector<u8> rsp;
    o.wbytes(kind);
    call(Op::AttachProcess, o.b, rsp);
    BufIn in(rsp);
    AttachProcessInfo ai;
    ai.status = in.r32();
    if (!ok(ai.status)) return ai;
    ai.pid = in.r64();
    ai.tid = in.r64();
    ai.proc_obj = in.r64();
    ai.thread_obj = in.r64();
    ai.auth = in.r64();
    ai.parent_pid = in.r64();
    ai.session_id = in.r32();
    ai.active_console_id = in.r32();
    ai.create_time = in.r64();
    ai.image_path = in.rstr();
    ai.cmdline = in.rstr();
    ai.cwd = in.rstr();
    ai.desktop = in.rstr();
    ai.suspended = in.r8() != 0;
    u32 n = in.r32();
    for (u32 i = 0; i < n && in.ok; ++i) {
        InheritedHandle h;
        h.handle = in.r64();
        h.objid = in.r64();
        h.access = in.r32();
        h.attributes = in.r32();
        h.kind = in.r8();
        h.con_kind = in.r8();
        h.console_sock = in.rbytes();
        ai.inherited.push_back(h);
    }
    ai.console_sock = in.rbytes();
    for (int i = 0; i < 3; ++i) ai.std_handle[i] = in.r64();
    ai.console_flags = in.r32();
    ai.console_group = in.r32();
    ai.local_system = in.r8() != 0;
    if (!in.ok) ai.status = st::UNSUCCESSFUL;
    return ai;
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
