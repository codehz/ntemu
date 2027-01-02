#include "server_internal.hpp"
#include "control.hpp"
#include "host_spawn.hpp"
#include "launch_spec.hpp"
#include "process_start.hpp"

namespace nt::server {

bool read_environment(int fd, std::vector<std::u16string>& out) {
    // After the 40-byte authentication record and 8-byte completion LUID:
    // byte count, then CreateEnvironmentBlock's double-NUL terminated UTF-16.
    constexpr off_t offset = 48;
    u32 bytes;
    if (::pread(fd, &bytes, sizeof(bytes), offset) != sizeof(bytes) ||
        bytes < 4 || bytes % 2 || bytes > kMaxEnvironmentBytes) return false;
    std::u16string block(bytes / 2, 0);
    if (::pread(fd, block.data(), bytes, offset + sizeof(bytes)) != bytes || block.back()) return false;
    std::vector<std::u16string> entries;
    for (size_t i = 0; i < block.size() - 1;) {
        const auto end = block.find(u'\0', i);
        if (end == i || end == block.size() - 1) return false;
        // A drive's current directory has a leading '=' (e.g. =C:=C:\\dir).
        auto& entry = entries.emplace_back(block, i, end - i);
        if (entry.find(u'=', 1) == entry.npos) return false;
        i = end + 1;
    }
    out = std::move(entries);
    return true;
}

// Application fd 3: UTF-16 logon block followed by per-launch assignments.
// Keep the boundary so host policy can be applied before explicit --env.
static int launch_environment(const std::vector<std::u16string>& desktop, const std::string& overrides) {
    std::u16string data;
    for (const auto& entry : desktop) data.append(entry).push_back(0);
    data.push_back(0);
    data.append(widen(overrides));
    const size_t bytes = data.size() * sizeof(char16_t);
    if (desktop.empty() || bytes > kMaxEnvironmentBytes) return -1;
    int fd = ::memfd_create("ntemu-environment", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (::write(fd, data.data(), bytes) != static_cast<ssize_t>(bytes)) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// Control clients never own NT handles. Keep only the reply channel until
// the NT exit is committed, independently of Linux child reaping.
void Server::launch_event(ProcState& ps) {
    auto it = launches.find(ps.proc->pid);
    if (it == launches.end()) return;
    auto& launch = it->second;
    using control::Op;
    if (ps.ready && !ps.exited) {
        if (control::send(launch.fd, Op::Ready, 0, instance_id, ps.proc->pid) && !launch.detach) return;
    } else if (ps.ready) {
        control::send(launch.fd, Op::Exit, ps.proc->exit_status, instance_id, ps.proc->pid);
    } else {
        control::send(launch.fd, Op::Error, 70, instance_id, 0, "host exited before process initialization");
    }
    ::close(launch.fd);
    launches.erase(it);
}

bool Server::launch(int fd, const control::Packet& request) {
    LaunchSpec spec;
    if (logging_off || !desktop_logon || !parse_launch(request, spec) ||
        (spec.image.size() + spec.cmdline.size() + spec.cwd.size()) * 2 > proto::kMaxMessage - 4096) return false;
    int env = launch_environment(desktop_environment, spec.overrides);
    if (env < 0) return false;
    auto ps = std::make_unique<ProcState>();
    auto p = ps->proc = std::make_shared<Process>();
    auto t = std::make_shared<Thread>();
    ps->workload = true;
    p->session_id = ss.sessions.active_console_id;
    auto pid = p->pid = t->pid = k.alloc_process_id();
    auto tid = ps->initial_tid = t->tid = k.alloc_thread_id();
    p->image_path = std::move(spec.image);
    p->command_line = std::move(spec.cmdline);
    ps->boot_cwd = std::move(spec.cwd);
    ps->create_time = p->create_time = t->create_time = system_time_100ns();
    p->sync_fd = make_wait_fd();
    t->sync_fd = make_wait_fd();
    if (p->sync_fd < 0 || t->sync_fd < 0 || !ok(bind_user(*ps, nullptr, nullptr, *t))) {
        ::close(env);
        return false;
    }
    ps->logon = desktop_logon;
    ps->authentication_id = desktop_logon->authentication_id;
    ps->identity.assign(std::begin(desktop_logon->sid), std::end(desktop_logon->sid));
    u64 auth;
    if (::getrandom(&auth, sizeof(auth), 0) != sizeof(auth) || !auth) {
        ::close(env);
        return false;
    }
    ps->auth = auth;
    ps->threads[tid] = t;
    ss.acquire(pid, ps->proc_obj = ss.add_object(p));
    ss.acquire(pid, ps->thread_objs[tid] = ss.add_object(t));
    ss.procs[pid] = std::move(ps);
    create_gate(*ss.procs[pid], tid, false);
    const auto& fds = request.fds;
    pid_t child = spawn_host(getpid(), instance_id, pid, auth, "application", system_root, spec.log,
                             fds[0], fds[1], fds[2], env, fds.size() == 4 ? fds[3] : STDERR_FILENO);
    ::close(env);
    if (child < 0) {
        cleanup_process(*ss.procs.at(pid));
        return false;
    }
    guests[pid].adopt(child, Clock::now() + std::chrono::seconds(10));
    launches[pid] = {fd, request.status == 1};
    return true;
}

bool Server::dispatch_control(int fd, int listener, bool& shutdown) {
    using control::Op;
    if (fd == listener) {
        int client = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (client < 0) return true;
        ucred peer{};
        socklen_t len = sizeof(peer);
        if (::getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &len) || peer.uid != getuid()) ::close(client);
        else if (watch_fd(client)) controls.insert(client);
        else ::close(client);
        return true;
    }
    if (!controls.erase(fd)) return false;
    unwatch_fd(fd);
    control::Packet packet;
    if (control::receive(fd, packet)) {
        std::string text;
        auto response = Op::Ready;
        if (shutdown || (packet.boot && packet.boot != instance_id)) {
            response = Op::Error;
            text = "runtime unavailable";
        } else if (!packet.profile.empty() && packet.profile != profile_name) {
            response = Op::Error;
            text = "runtime profile mismatch: requested " + packet.profile + ", running " +
                   (profile_name.empty() ? "without a profile" : profile_name);
        } else if (packet.op == Op::Launch) {
            if (launch(fd, packet)) return true;
            response = Op::Error;
            text = "cannot start application";
        } else if (packet.op == Op::Ps) {
            text = "PID\tPPID\tHOST\tIMAGE\n";
            for (const auto& [id, ps] : ss.procs) {
                if (!ps->exited) text += std::to_string(id) + "\t" + std::to_string(ps->parent_pid) + "\t" +
                    std::to_string(ps->host_pid) + "\t" + narrow(ps->proc->image_path) + "\n";
            }
        } else if (packet.op == Op::Status) {
            text = "ready boot=" + std::to_string(instance_id) + " pid=" + std::to_string(getpid()) + "\n";
        } else if (packet.op == Op::Shutdown) {
            shutdown = true;
            shutdown_reply = fd;
            return true;
        } else response = Op::Error;
        control::send(fd, response, 0, instance_id, 0, text);
    }
    ::close(fd);
    return true;
}

}  // namespace nt::server
