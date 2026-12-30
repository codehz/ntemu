#pragma once
#include <sys/wait.h>
#include "server_state.hpp"

namespace nt::server {
struct Server;

// One exclusive owner per Linux child. Never use an NT process id here.
struct HostSupervisor {
    HostSupervisor() = default;
    HostSupervisor(const HostSupervisor&) = delete;
    ~HostSupervisor() { stop(); }

    pid_t child = 0;
    u64 generation = 0;
    int exit_watch = -1;
    bool ready = false;
    Clock::time_point deadline{};

    void adopt(pid_t pid, Clock::time_point until = Clock::time_point::max());
    bool watch(Server&);
    void mark_ready();
    bool terminate(int signal = SIGKILL);
    bool reap(int options = WNOHANG);
    void stop();
};
} // namespace nt::server
