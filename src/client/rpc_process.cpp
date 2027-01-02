#include "kernel_client.hpp"
#include "typed_call.hpp"

#include <poll.h>
#include "abi/condrv.hpp"
#include <sys/socket.h>
#include <cstring>
#include "log.hpp"
#include <sys/syscall.h>
#include <unistd.h>

#include "object.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

bool KernelClient::spawn_console(const std::string& key, proto::ConsoleMode mode, std::string& error) {
    BufOut out;
    out.w32(static_cast<u32>(mode));
    out.w32(g_verbose);
    out.wbytes(key);
    // Kernel RPC carries one descriptor. Queue the launcher's exact stdio
    // and trace descriptors before dispatch; Runtime must never wait on us.
    int transfer = diagnostic_fd;
    if (mode == proto::ConsoleMode::Tty) {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
            error = std::strerror(errno);
            return false;
        }
        int fds[] = {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO, diagnostic_fd};
        alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(fds))]{};
        char tag = 'T';
        iovec data{&tag, 1};
        msghdr msg{};
        msg.msg_iov = &data;
        msg.msg_iovlen = 1;
        msg.msg_control = rights;
        msg.msg_controllen = sizeof(rights);
        auto* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(fds));
        std::memcpy(CMSG_DATA(c), fds, sizeof(fds));
        ssize_t sent;
        do sent = ::sendmsg(pair[0], &msg, MSG_NOSIGNAL); while (sent < 0 && errno == EINTR);
        ::close(pair[0]);
        if (sent != 1) {
            error = "cannot transfer console descriptors";
            ::close(pair[1]);
            return false;
        }
        transfer = pair[1];
    }
    std::span<const u8> response;
    int ready = -1;
    call(Op::SpawnConsole, out.b, response, transfer, &ready);
    if (mode == proto::ConsoleMode::Tty) ::close(transfer);
    BufIn in(response);
    auto status = in.r32();
    error = in.rbytes();
    if (ready >= 0) {
        pollfd p{ready, POLLIN, 0};
        int n;
        do n = ::poll(&p, 1, 10000); while (n < 0 && errno == EINTR);
        ::close(ready);
        if (in.ok && in.at == in.n && ok(status) && n > 0 && (p.revents & POLLIN)) {
            // Teardown wakes the same event if the PE dies before READ_IO.
            BufOut query;
            query.w32(condrv::GetServerPid);
            query.wbytes(key);
            auto result = console_request(query);
            if (ok(result.r32()) && result.r64() && result.ok) return true;
            error = "conhost.exe exited before accepting requests";
        }
    }
    if (error.empty()) error = "Runtime rejected console launch";
    return false;
}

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
    std::span<const u8> rsp;
    call(Op::SetProcessImage, o.b, rsp);
}

ProcessInfo KernelClient::open_process(u64 pid) {
    BufOut o;
    o.w64(pid);
    std::span<const u8> rsp;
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

NTSTATUS KernelClient::query_service_token(u64 object, u32 access, LogonToken& data, u32 request) {
    auto r = typed_call(wire::QueryServiceToken{wire::ObjectId{object}, access, request});
    if (ok(r.status)) data = r.body.logon;
    return r.status;
}

ThreadInfo KernelClient::open_thread(u64 pid, u64 tid) {
    BufOut o;
    o.w64(pid);
    o.w64(tid);
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
    call(Op::TerminateThread, o.b, rsp);
    BufIn in(rsp);
    if (!ok(in.r32())) return false;
    return in.r8() != 0;
}

NTSTATUS KernelClient::terminate_process(u64 proc_objid, NTSTATUS status) {
    BufOut o;
    o.w64(proc_objid);
    o.w32(status);
    std::span<const u8> rsp;
    call(Op::TerminateProcess, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

std::vector<ProcessInfo> KernelClient::list_processes() {
    BufOut o;
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
    call(Op::AttachFactory, o.b, rsp);
    return BufIn(rsp).r32();
}

ThreadInfo KernelClient::create_thread(u64 proc_objid, u64 start, u64 param, u32 flags) {
    BufOut o;
    o.w64(proc_objid);
    o.w64(start);
    o.w64(param);
    o.w32(flags);
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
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
    std::span<const u8> rsp;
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
                                               const std::u16string& cwd, const std::u16string& desktop,
                                               const std::u16string& window_title, u32 flags,
                                               const std::vector<InheritedHandle>& inherited,
                                               const std::string& console_key, u64 std_in, u64 std_out, u64 std_err,
                                               u32 console_flags, u32 console_group, NewConsole new_console, const ChildFilter* filter,
                                               ServicePrimary primary, int env_fd) {
    wire::CreateProcess<true> request{image_path, cmdline, cwd, desktop, window_title, flags, inherited,
        {console_key, wire::Handle{std_in}, wire::Handle{std_out}, wire::Handle{std_err},
         console_flags, console_group, new_console}, {}};
    if (filter) request.filter = *filter;
    request.primary = primary;
    request.default_dacl = filter ? filter->default_dacl : current_primary_token()->snapshot().default_dacl;
    BufOut body;
    wire::encode(body, request);
    if (body.b.size() > proto::kMaxPayload) return {.status = st::NAME_TOO_LONG};
    std::span<const u8> bytes;
    int ready_fd = -1;
    call(Op::CreateProcess, body.b, bytes, env_fd, &ready_fd);
    auto r = wire::response<decltype(request)>(bytes, ready_fd);
    CreateProcessInfo out;
    auto& b = r.body;
    out.status = r.status;
    if (!ok(r.status)) return out;
    out.pid = b.ids.pid.value;
    out.tid = b.ids.tid.value;
    out.proc_obj = b.ids.proc_obj.value;
    out.thread_obj = b.ids.thread_obj.value;
    out.session_id = b.session.value;
    out.create_time = b.create_time;
    out.ready_fd = r.fd;
    return out;
}

NTSTATUS KernelClient::bootstrap(const std::u16string& name, u64& generation, int& fd) {
    BufOut out;
    out.wstr(name);
    out.w64(generation);
    std::span<const u8> rsp;
    call(Op::Bootstrap, out.b, rsp, -1, &fd);
    BufIn in(rsp);
    auto s = in.r32();
    if (s == st::PENDING) generation = in.r64();
    return s;
}

NTSTATUS KernelClient::publish_host(u32 mask) {
    BufOut out;
    out.w32(mask);
    std::span<const u8> rsp;
    call(Op::PublishHost, out.b, rsp);
    return BufIn(rsp).r32();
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
    out.window_title = std::move(b.window_title);
    out.suspended = b.suspended;
    out.inherited = std::move(b.inherited);
    out.console_key = std::move(b.console.key);
    out.new_console = b.console.allocation;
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
                                         u64 arena_size, int* shutdown_fd) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(peb);
    o.w64(image_base);
    o.w64(pp);
    o.w64(arena_base);
    o.w64(arena_size);
    std::span<const u8> rsp;
    call(Op::SetProcessReady, o.b, rsp, -1, shutdown_fd);
    BufIn in(rsp);
    return in.r32();
}

ProcessStateInfo KernelClient::process_state(u64 proc_obj) {
    BufOut o;
    o.w64(proc_obj);
    std::span<const u8> rsp;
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
