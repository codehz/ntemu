#include "companion.hpp"
#include "instance.hpp"

#include <fcntl.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>

using namespace nt;
static void start_account_server(const std::string& source, const std::string& stage) {
    auto runtime = companion("ntemu-runtime");
    auto child = ::fork();
    if (child < 0) throw std::runtime_error("cannot start setup");
    if (!child) {
        ::unsetenv("NTEMU_SERVER_STATS");
        ::unsetenv("NTEMU_THEME"); // Staging has no desktop or theme clients.
        ::unsetenv("SSL_CERT_FILE");
        ::execl(runtime.c_str(), "ntemu-runtime", "--verify-account", "--instance", stage.c_str(),
                "--root", source.c_str(), static_cast<char*>(nullptr));
        _exit(70);
    }
    int status;
    while (::waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) throw std::runtime_error("cannot wait for setup");
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) throw std::runtime_error("Administrator initialization failed");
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
