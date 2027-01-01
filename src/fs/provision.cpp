#include "fs.hpp"
#include "instance.hpp"
#include "kernel_client.hpp"

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>

using namespace nt;
static void start_account_server(const std::string& source, const std::string& stage) {
    // The kernel normally double-forks. Reap this private server and its
    // helpers before moving the registry and drive to their permanent path.
    int prior;
    if (::prctl(PR_GET_CHILD_SUBREAPER, &prior) || ::prctl(PR_SET_CHILD_SUBREAPER, 1))
        throw std::runtime_error("cannot supervise setup");
    auto child = ::fork();
    if (child < 0) throw std::runtime_error("cannot start setup");
    if (!child) {
        ::unsetenv("NTEMU_SERVER_STATS");
        ::unsetenv("NTEMU_THEME"); // Staging has no desktop or theme clients.
        ::unsetenv("SSL_CERT_FILE");
        InstancePaths paths;
        if (!prepare_instance(paths, source, stage)) _exit(70);
        fs_init(paths.root);
        client().start();
        _exit(ok(client().ensure_desktop(true)) ? 0 : 70);
    }
    int result = -1;
    for (;;) {
        int status;
        auto pid = ::waitpid(-1, &status, 0);
        if (pid < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            throw std::runtime_error("cannot wait for setup");
        }
        if (pid == child && WIFEXITED(status)) result = WEXITSTATUS(status);
    }
    if (::prctl(PR_SET_CHILD_SUBREAPER, prior)) throw std::runtime_error("cannot restore child supervision");
    if (result) throw std::runtime_error("Administrator initialization failed (stage " + std::to_string(result) + ")");
}

void nt::provision_administrator(const std::string& source, const std::string& stage) {
    auto pending = stage + "/login.pending";
    int marker = ::open(pending.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (marker < 0) throw std::runtime_error("cannot mark account setup");
    ::close(marker);
    int fd = ::open((stage + "/login.key").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throw std::runtime_error("cannot create instance login material");
    unsigned char key[32];
    bool saved = ::getrandom(key, sizeof(key), 0) == sizeof(key) && ::write(fd, key, sizeof(key)) == sizeof(key);
    ::explicit_bzero(key, sizeof(key));
    if (::close(fd) || !saved) throw std::runtime_error("cannot initialize instance login material");
    start_account_server(source, stage);
    if (::unlink(pending.c_str())) throw std::runtime_error("cannot finish account setup");
    const auto profile = std::filesystem::path(stage) / "rootfs/Users/Administrator";
    for (auto name : {"Desktop", "Documents", "Downloads", "AppData/Local/Temp", "AppData/Roaming"})
        std::filesystem::create_directories(profile / name);
    for (auto dir : {"ServiceProfiles/LocalService", "ServiceProfiles/NetworkService", "System32/config/systemprofile"}) {
        auto service = std::filesystem::path(stage) / "rootfs/Windows" / dir;
        std::filesystem::create_directories(service / "AppData/Local/Temp");
        std::filesystem::create_directories(service / "AppData/Roaming");
    }
    // Require a real cold logon against the persisted SAM before publication.
    start_account_server(source, stage);
}
