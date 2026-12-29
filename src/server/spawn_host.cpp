#include "server_internal.hpp"
#include <sys/prctl.h>
#include <sys/wait.h>

namespace nt::server {
int Server::spawn_host(Identity id_kind, u64 pid, u64 auth) {
    return spawn_detached(kind(id_kind), pid, auth);
}

static pid_t fork_detached(int output = -1) {
    auto parent = ::getpid();
    auto child = ::fork();
    if (child != 0) return child;
    if (::setsid() < 0 || ::prctl(PR_SET_PDEATHSIG, SIGKILL) || ::getppid() != parent) _exit(126);
    int fd = ::open("/dev/null", O_RDWR);
    if (fd < 0 || ::dup2(fd, 0) < 0 || ::dup2(output >= 0 ? output : fd, 1) < 0 ||
        ::dup2(fd, 2) < 0 || ::syscall(SYS_close_range, 3u, ~0u, 0)) _exit(126);
    return 0;
}

int Server::spawn_detached(const char* host_kind, u64 pid, u64 auth) {
    auto id = std::to_string(pid), token = std::to_string(auth), level = std::to_string(g_verbose);
    if (auto child = fork_detached()) return child;
    if (host_kind)
        ::execl("/proc/self/exe", "ntemu", "--system-process", host_kind, id.c_str(), token.c_str(),
                system_root.c_str(), level.c_str(), static_cast<char*>(nullptr));
    else
        ::execl("/proc/self/exe", "ntemu", "--child", id.c_str(), token.c_str(),
                system_root.c_str(), level.c_str(), static_cast<char*>(nullptr));
    _exit(127);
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
    theme_child = fork_detached(pipe[1]);
    if (!theme_child) {
        ::execl("/proc/self/exe", "ntemu", "--theme-host", system_root.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    ::close(pipe[1]);
    theme_ready = pipe[0];
    if (theme_child < 0 || (theme_exit = ::pidfd_open(theme_child, 0)) < 0) {
        stop_theme();
        return;
    }
    watch_fd(theme_ready);
    watch_fd(theme_exit);
    theme_deadline = Clock::now() + std::chrono::seconds(15);
}

void Server::finish_theme_start(bool ready) {
    if (theme_ready < 0) return;
    close_fd(theme_ready);
    if (!ready) {
        LOG_INFO("[theme] publisher unavailable; continuing with classic controls");
        if (theme_child > 0) ::kill(theme_child, SIGKILL);
    }
    for (auto& [fd, c] : ss.conns)
        if (!c->host_socket && !c->registry_peer) watch_fd(fd);
}

// Only called after pidfd readiness or outside the dispatcher.
void Server::stop_theme() {
    close_fd(theme_ready);
    close_fd(theme_exit);
    if (theme_child > 0) {
        ::kill(theme_child, SIGKILL);
        while (::waitpid(theme_child, nullptr, 0) < 0 && errno == EINTR) {}
    }
    theme_child = 0;
}

} // namespace nt::server
