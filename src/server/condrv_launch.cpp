#include "server_internal.hpp"
#include "console.hpp"
#include "host_spawn.hpp"

namespace nt::server {

NTSTATUS Server::launch_conhost(Conn& conn, const std::string& key, int log, int trace, u64& pid) {
    pid = 0;
    auto parent = ss.procs.find(conn.pid);
    if (parent == ss.procs.end() || parent->second->exited || parent->second->draining)
        return st::PROCESS_IS_TERMINATING;
    auto& owner = *parent->second;
    auto ps = std::make_unique<ProcState>();
    auto p = ps->proc = std::make_shared<Process>();
    auto t = std::make_shared<Thread>();
    const auto child_pid = p->pid = t->pid = k.alloc_process_id();
    const auto tid = ps->initial_tid = t->tid = k.alloc_thread_id();
    ps->parent_pid = p->parent_pid = conn.pid;
    p->session_id = owner.proc->session_id;
    ps->boot_cwd = u"C:\\Windows\\System32\\";
    p->image_path = ps->boot_cwd + u"conhost.exe";
    p->command_line = p->image_path + u" -ForceNoHandoff --server 0x40";
    ps->create_time = p->create_time = t->create_time = system_time_100ns();
    p->sync_fd = make_wait_fd();
    if (p->sync_fd < 0) return sync_status(p->sync_fd);
    t->sync_fd = make_wait_fd();
    if (t->sync_fd < 0) return sync_status(t->sync_fd);
    auto status = bind_user(*ps, &owner, conn.thread.get(), *t);
    if (!ok(status)) return status;
    ps->logon = owner.logon;
    ps->identity = owner.identity;
    ps->authentication_id = owner.authentication_id;
    ps->account = owner.account;
    ps->default_dacl = owner.default_dacl;
    ps->workload = false;
    auto& server = ps->inherited.emplace_back();
    server.handle = 0x40;
    server.access = 0x12019F;
    server.kind = 1;
    server.con_kind = static_cast<u8>(ConKind::Server);
    server.console_sock = key;

    u64 auth;
    if (::getrandom(&auth, sizeof(auth), 0) != sizeof(auth) || !auth) return st::INSUFFICIENT_RESOURCES;
    ps->auth = auth;
    // A guest with a parent needs a complete UTF-16 environment on fd 3, not launch overrides.
    static constexpr char16_t environment[] =
        u"ComSpec=C:\\Windows\\System32\\cmd.exe\0Path=C:\\Windows\\System32;C:\\Windows\0"
        u"SystemDrive=C:\0SystemRoot=C:\\Windows\0TEMP=C:\\Windows\\Temp\0TMP=C:\\Windows\\Temp\0windir=C:\\Windows\0";
    int env = ::memfd_create("ntemu-env", MFD_CLOEXEC);
    if (env < 0) return sync_status(-errno);
    if (::write(env, environment, sizeof(environment)) != static_cast<ssize_t>(sizeof(environment))) {
        ::close(env);
        return st::INSUFFICIENT_RESOURCES;
    }
    if (ps->logon && ps->logon->restrictions.package.active()) {
        ps->package_objects = owner.package_objects;
        for (auto id : ps->package_objects) ss.acquire(child_pid, id);
    }
    ps->threads[tid] = t;
    ss.acquire(child_pid, ps->proc_obj = ss.add_object(p));
    ss.acquire(child_pid, ps->thread_objs[tid] = ss.add_object(t));
    ss.procs[child_pid] = std::move(ps);
    create_gate(*ss.procs.at(child_pid), tid, false);
    // The child role with an empty boot_console is detached. The application role
    // would allocate another console for a CUI image and recurse into this launch.
    auto child = spawn_host(getpid(), instance_id, child_pid, auth, nullptr, system_root, log,
                            -1, -1, -1, env, trace);
    ::close(env);
    if (child < 0) {
        cleanup_process(*ss.procs.at(child_pid));
        return st::INSUFFICIENT_RESOURCES;
    }
    guests[child_pid].adopt(child, Clock::now() + std::chrono::seconds(10));
    pid = child_pid;
    return st::SUCCESS;
}

}  // namespace nt::server
