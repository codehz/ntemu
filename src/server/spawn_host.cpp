#include "server_internal.hpp"
#include <sys/prctl.h>

namespace nt::server {
int Server::spawn_host(Identity id_kind, u64 pid, u64 auth) {
    return spawn_detached(kind(id_kind), pid, auth);
}

int Server::spawn_detached(const char* host_kind, u64 pid, u64 auth) {
    auto id = std::to_string(pid), token = std::to_string(auth), level = std::to_string(g_verbose);
    auto parent = ::getpid();
    auto child = ::fork();
    if (child != 0) return child;
    if (::setsid() < 0 || ::prctl(PR_SET_PDEATHSIG, SIGKILL) || ::getppid() != parent ||
        ::syscall(SYS_close_range, 0u, ~0u, 0)) _exit(126);
    int fd = ::open("/dev/null", O_RDWR);
    if (fd != 0 || ::dup2(fd, 1) < 0 || ::dup2(fd, 2) < 0) _exit(126);
    if (host_kind)
        ::execl("/proc/self/exe", "ntemu", "--system-process", host_kind, id.c_str(), token.c_str(),
                system_root.c_str(), level.c_str(), static_cast<char*>(nullptr));
    else
        ::execl("/proc/self/exe", "ntemu", "--child", id.c_str(), token.c_str(),
                system_root.c_str(), level.c_str(), static_cast<char*>(nullptr));
    _exit(127);
}
} // namespace nt::server
