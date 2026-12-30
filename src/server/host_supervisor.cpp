#include "server_internal.hpp"

namespace nt::server {
void HostSupervisor::adopt(pid_t pid, Clock::time_point until) {
    if (pid <= 0) return;
    child = pid;
    ++generation;
    deadline = until;
}

bool HostSupervisor::watch(Server& srv) {
    if (!child || (exit_watch = ::pidfd_open(child, 0)) < 0) return false;
    srv.watch_fd(exit_watch);
    return true;
}

void HostSupervisor::mark_ready() {
    ready = true;
    deadline = Clock::time_point::max();
}

bool HostSupervisor::terminate(int signal) {
    return child && ::kill(child, signal) == 0;
}

bool HostSupervisor::reap(int options) {
    if (!child) return true;
    pid_t result;
    do result = ::waitpid(child, nullptr, options); while (result < 0 && errno == EINTR);
    if (result != child && !(result < 0 && errno == ECHILD)) return false;
    if (exit_watch >= 0) ::close(exit_watch);
    exit_watch = -1;
    child = 0;
    ready = false;
    deadline = {};
    return true;
}

// Only on teardown, setup failure or pidfd readiness. Poll with reap() otherwise.
void HostSupervisor::stop() {
    terminate();
    reap(0);
}
} // namespace nt::server
