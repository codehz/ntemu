#include "server_internal.hpp"
#include "console.hpp"
#include "host_spawn.hpp"
#include "terminal_launch.hpp"
#include <sys/ioctl.h>
#include <cstdlib>

namespace nt::server {

namespace {

struct TerminalPipes {
    int input[2] = {-1, -1}, output[2] = {-1, -1}, resize[2] = {-1, -1};
    int listener = -1;
    int source = -1, display = -1; // borrowed PTY directions
    std::string endpoint;

    ~TerminalPipes() {
        for (int fd : {input[0], input[1], output[0], output[1], resize[0], resize[1], listener})
            if (fd >= 0) ::close(fd);
    }

    bool prepare(bool external, const int* tty) {
        if (external) {
            u64 token;
            if (::getrandom(&token, sizeof(token), 0) != sizeof(token)) return false;
            endpoint = "ntemu-vt-" + std::to_string(token);
            sockaddr_un addr;
            listener = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (listener < 0 || !terminal_address(addr, endpoint) ||
                ::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) || ::listen(listener, 1))
                return false;
        } else {
            if (tty && ::isatty(tty[0])) source = tty[0];
            if (tty && ::isatty(tty[1])) display = tty[1];
            else if (tty && ::isatty(tty[2])) display = tty[2];
            if (source < 0 && display < 0) return false;
        }
        return !::pipe2(input, O_CLOEXEC) && !::pipe2(output, O_CLOEXEC) && !::pipe2(resize, O_CLOEXEC);
    }

    std::u16string arguments() const {
        winsize size{};
        for (int fd : {display, source}) {
            if (fd >= 0 && !::ioctl(fd, TIOCGWINSZ, &size) && size.ws_col && size.ws_row) break;
        }
        int width = size.ws_col ? std::min<int>(size.ws_col, INT16_MAX) : 80;
        int height = size.ws_row ? std::min<int>(size.ws_row, INT16_MAX) : 25;
        return u" --headless --width " + widen(std::to_string(width)) + u" --height " +
               widen(std::to_string(height)) + u" --signal 0x44";
    }
};

const char* setting(const char* name) {
    const char* value = std::getenv(name);
    return value && *value ? value : nullptr;
}

}  // namespace

NTSTATUS Server::launch_conhost(Conn& conn, const std::string& key, int log, int trace, u64& pid,
                                proto::ConsoleMode mode, const int* tty) {
    using proto::ConsoleMode;
    pid = 0;
    auto parent = ss.procs.find(conn.pid);
    if (parent == ss.procs.end() || parent->second->exited || parent->second->draining)
        return st::PROCESS_IS_TERMINATING;
    auto& owner = *parent->second;
    if (mode > ConsoleMode::Terminal) return st::INVALID_PARAMETER;
    if (mode == ConsoleMode::Terminal && !owner.proc->session_id) return st::ACCESS_DENIED;
    auto terminal = mode == ConsoleMode::Terminal ? setting("NTEMU_TERMINAL") : nullptr;
    if (mode == ConsoleMode::Terminal && !terminal && !setting("WAYLAND_DISPLAY") && !setting("DISPLAY"))
        return st::UNSUCCESSFUL;
    bool vt = mode == ConsoleMode::Tty || terminal;
    TerminalPipes pipes;
    if (vt && !pipes.prepare(terminal != nullptr, tty)) return st::UNSUCCESSFUL;
    auto ps = std::make_unique<ProcState>();
    auto p = ps->proc = std::make_shared<Process>();
    auto t = std::make_shared<Thread>();
    const auto child_pid = p->pid = t->pid = k.alloc_process_id();
    const auto tid = ps->initial_tid = t->tid = k.alloc_thread_id();
    ps->parent_pid = p->parent_pid = conn.pid;
    p->session_id = owner.proc->session_id;
    ps->boot_cwd = u"C:\\Windows\\System32\\";
    p->image_path = ps->boot_cwd + u"conhost.exe";
    p->command_line = p->image_path + u" -ForceNoHandoff";
    if (vt) p->command_line += pipes.arguments();
    p->command_line += u" --server 0x40";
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
    if (vt) {
        // fd 0 and 1 become ordinary boot stdio Pipes. Reserve fd 2 solely
        // for the synchronous ConPTY signal reader, not a second std handle.
        ps->boot_std[2] = ~0ull;
        auto& signal = ps->inherited.emplace_back();
        signal.handle = 0x44;
        signal.access = 0x120089;
        signal.kind = 3;
    } else {
        // A non-null input stream selects VT input even without --headless.
        // An inherited /dev/null would immediately close the client's console.
        for (auto& handle : ps->boot_std) handle = ~0ull;
    }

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
                            pipes.input[0], pipes.output[1], pipes.resize[0], env, trace);
    ::close(env);
    if (child < 0) {
        cleanup_process(*ss.procs.at(child_pid));
        return st::INSUFFICIENT_RESOURCES;
    }
    guests[child_pid].adopt(child, Clock::now() + std::chrono::seconds(10));
    if (vt) {
        auto supervise = [&](pid_t linux_pid) {
            if (linux_pid < 0) return false;
            auto helper = std::make_unique<HostSupervisor>();
            helper->adopt(linux_pid);
            if (!helper->watch(*this)) return false;
            int watch = helper->exit_watch;
            consoles.emplace(watch, std::move(helper));
            return true;
        };
        // External emulators can reparent or close inherited descriptors.
        // The handoff child owns the listener and passes only bridge ends.
        auto helper = spawn_host(getpid(), instance_id, 0, 0, terminal ? "vt-handoff" : "vt-tty",
                                 system_root, 0, terminal ? pipes.listener : pipes.source, pipes.display,
                                 pipes.input[1], pipes.output[0], pipes.resize[1]);
        if (!supervise(helper) || (terminal && !supervise(spawn_terminal(terminal, pipes.endpoint)))) {
            guests.at(child_pid).terminate();
            return st::UNSUCCESSFUL;
        }
    }
    pid = child_pid;
    return st::SUCCESS;
}

}  // namespace nt::server
