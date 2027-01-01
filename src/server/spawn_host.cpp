#include "server_internal.hpp"
#include "companion.hpp"
#include <sys/prctl.h>

namespace nt::server {
static pid_t fork_detached(int output = -1, int input = -1) {
    auto parent = ::getpid();
    auto child = ::fork();
    if (child != 0) return child;
    if (::setsid() < 0 || ::prctl(PR_SET_PDEATHSIG, SIGKILL) || ::getppid() != parent) _exit(126);
    int fd = ::open("/dev/null", O_RDWR);
    if (fd < 0 || ::dup2(input >= 0 ? input : fd, 0) < 0 || ::dup2(output >= 0 ? output : fd, 1) < 0 ||
        ::dup2(fd, 2) < 0 || ::syscall(SYS_close_range, 3u, ~0u, 0)) _exit(126);
    return 0;
}

int Server::spawn_detached(const char* host_kind, u64 pid, u64 auth, int output, int input) {
    auto id = std::to_string(pid), token = std::to_string(auth), level = std::to_string(g_verbose);
    auto exe = companion("ntemu-host");
    if (auto child = fork_detached(output, input)) return child;
    if (host_kind)
        ::execl(exe.c_str(), "ntemu-host", "--system-process", host_kind, id.c_str(), token.c_str(),
                system_root.c_str(), level.c_str(), static_cast<char*>(nullptr));
    else
        ::execl(exe.c_str(), "ntemu-host", "--child", id.c_str(), token.c_str(),
                system_root.c_str(), level.c_str(), static_cast<char*>(nullptr));
    _exit(127);
}

// The dispatcher brokers only connections. Never wait for DWrite startup or
// a font request here: the guest itself uses this server during both.
void Server::connect_font(Conn& conn) {
    if (!font.child) {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair))
            return reply_status(conn, st::NO_MEMORY);
        auto exe = companion("ntemu-host");
        auto pid = fork_detached(pair[1]);
        if (!pid) {
            ::execl(exe.c_str(), "ntemu-host", "--font-host", system_root.c_str(), static_cast<char*>(nullptr));
            _exit(127);
        }
        ::close(pair[1]);
        font_control = pair[0];
        font.adopt(pid);
        if (!font.watch(*this)) {
            stop_font();
            return reply_status(conn, st::UNSUCCESSFUL);
        }
        font.mark_ready();
    }
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair))
        return reply_status(conn, st::NO_MEMORY);
    bool queued = proto::send_message(font_control, Op::ConnectFont, {}, pair[1]);
    ::close(pair[1]);
    if (queued) {
        BufOut out;
        out.w32(st::SUCCESS);
        out.w64(font.generation);
        reply(conn, out, pair[0]);
    } else reply_status(conn, st::UNSUCCESSFUL);
    ::close(pair[0]);
}

void Server::stop_font() {
    close_fd(font_control);
    font.stop();
}

void Server::start_theme() {
    auto& session = ss.sessions.entries.at(ss.sessions.active_console_id);
    const char* frame = std::getenv("NTEMU_FRAME");
    if (frame && !std::strcmp(frame, "composited")) {
        session.request_composition = true;
        const char* backend = std::getenv("NTEMU_DISPLAY");
        session.composition_available = backend && !std::strcmp(backend, "headless");
        LOG_INFO("[frame] composited requested; using classic until Aero is active");
    } else if (frame && std::strcmp(frame, "basic")) {
        LOG_INFO("[frame] invalid NTEMU_FRAME; using basic when Aero is active");
    }
    const char* enabled = std::getenv("NTEMU_THEME");
    if (!enabled || std::strcmp(enabled, "1")) return;
    int pipe[2];
    if (::pipe2(pipe, O_CLOEXEC | O_NONBLOCK)) return;
    auto exe = companion("ntemu-host");
    auto pid = fork_detached(pipe[1]);
    if (!pid) {
        ::execl(exe.c_str(), "ntemu-host", "--theme-host", system_root.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    ::close(pipe[1]);
    theme_ready = pipe[0];
    theme.adopt(pid, Clock::now() + std::chrono::seconds(15));
    if (!theme.watch(*this)) {
        stop_theme();
        return;
    }
    watch_fd(theme_ready);
}

void Server::finish_theme_start(bool ready) {
    if (theme_ready < 0) return;
    close_fd(theme_ready);
    if (!ready) {
        LOG_INFO("[theme] publisher unavailable; continuing with classic controls");
        theme.terminate();
    } else theme.mark_ready();
    for (auto [fd, serial] : theme_waiters) {
        auto it = ss.conns.find(fd);
        if (it == ss.conns.end() || it->second->serial != serial) continue;
        std::vector<u8> empty;
        BufIn in(empty);
        handle(*it->second, Op::UserShared, in, -1);
    }
    theme_waiters.clear();
}

// Only called after pidfd readiness or outside the dispatcher.
void Server::stop_theme() {
    close_fd(theme_ready);
    theme.stop();
}

} // namespace nt::server
