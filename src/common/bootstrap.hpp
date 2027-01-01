#pragma once

#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace nt {

inline uint64_t host_boot_id = 0;

struct HostBootstrap {
    pid_t parent;
    uint64_t boot, pid, auth;
    int log;
    char role[16];
    char root[PATH_MAX];
    char console[sizeof(sockaddr_un::sun_path)];
};

inline constexpr int kBootstrapSeals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;

inline bool read_bootstrap(HostBootstrap& boot) {
    constexpr int fd = 4;
    struct stat info;
    int seals = ::fcntl(fd, F_GET_SEALS);
    bool valid = seals >= 0 && (seals & kBootstrapSeals) == kBootstrapSeals &&
                 !::fstat(fd, &info) && info.st_size == sizeof(boot) &&
                 ::pread(fd, &boot, sizeof(boot), 0) == sizeof(boot);
    ::close(fd);
    // Arm first so a parent exit between exec and prctl cannot go unnoticed.
    return valid && std::memchr(boot.role, 0, sizeof(boot.role)) && std::memchr(boot.root, 0, sizeof(boot.root)) &&
           std::memchr(boot.console, 0, sizeof(boot.console)) && boot.boot && boot.root[0] && boot.log >= 0 &&
           !::prctl(PR_SET_PDEATHSIG, SIGKILL) && boot.parent > 0 && ::getppid() == boot.parent;
}

}  // namespace nt
