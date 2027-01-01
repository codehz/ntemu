#include "private_runtime.hpp"

#include "companion.hpp"
#include "control.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>

namespace nt {
namespace {

int spawn_runtime(pid_t& child, const char* exe, char* const argv[], int socket) {
    posix_spawn_file_actions_t actions;
    int err = posix_spawn_file_actions_init(&actions);
    if (err) return err;

    // Install the socket first: either endpoint may occupy a closed standard
    // descriptor or fd 3. Spawn dup2 also clears CLOEXEC for a self-dup.
    err = posix_spawn_file_actions_adddup2(&actions, socket, 3);
    if (!err) err = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (!err) err = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
    if (!err) err = posix_spawn_file_actions_addclosefrom_np(&actions, 4);

    posix_spawnattr_t attr;
    if (!err) err = posix_spawnattr_init(&attr);
    if (!err) {
        err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
        if (!err) err = posix_spawn(&child, exe, &actions, &attr, argv, environ);
        posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&actions);
    return err;
}

const char* option(const std::string& value, const char* variable) {
    if (!value.empty()) return value.c_str();
    return std::getenv(variable);
}

}  // namespace

PrivateRuntime::~PrivateRuntime() {
    finish();
}

int PrivateRuntime::start(const std::string& instance, const std::string& root,
                          bool ephemeral, bool create_only) try {
    if (child_ != -1) {
        std::fputs("ntemu: private runtime already started\n", stderr);
        return -1;
    }
    auto exe = companion("ntemu-runtime");
    const char* directory = option(instance, "NTEMU_INSTANCE");
    const char* installation = option(root, "NTEMU_ROOT");
    std::string transient;
    if (ephemeral) {
        auto pattern = (std::filesystem::temp_directory_path() / "ntemu-XXXXXX").string();
        if (!::mkdtemp(pattern.data())) {
            std::perror("ntemu: create temporary instance");
            return -1;
        }
        temporary_.swap(pattern);
        transient = temporary_ + "/instance";
        directory = transient.c_str();
    } else if (create_only && (!directory || !*directory)) {
        std::fputs("ntemu: specify --instance DIR or set NTEMU_INSTANCE\n", stderr);
        return -1;
    }

    const char* args[] = {"ntemu-runtime", "--private-fd", "3", nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    int next = 3;
    if (directory && *directory) {
        args[next++] = "--instance";
        args[next++] = directory;
    }
    if (installation && *installation) {
        args[next++] = "--root";
        args[next++] = installation;
    }
    if (create_only) args[next] = "--create-only";

    int sockets[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) < 0) {
        std::perror("ntemu: private socketpair");
        finish();
        return -1;
    }
    // Keep the CLI's control endpoint out of the Launch stdio descriptors.
    int local = sockets[0];
    if (local < 3) {
        local = ::fcntl(sockets[0], F_DUPFD_CLOEXEC, 3);
        if (local < 0) std::perror("ntemu: duplicate control socket");
        ::close(sockets[0]);
        if (local < 0) {
            ::close(sockets[1]);
            finish();
            return -1;
        }
    }
    pid_t pid;
    int err = spawn_runtime(pid, exe.c_str(), const_cast<char**>(args), sockets[1]);
    ::close(sockets[1]);
    if (err) {
        std::fprintf(stderr, "ntemu: spawn ntemu-runtime: %s\n", std::strerror(err));
    } else {
        child_ = pid;
        if (create_only) {
            ::close(local);
            return reap() ? 0 : -1;
        }
        control::Packet reply;
        if (!control::receive(local, reply)) {
            std::perror("ntemu: receive runtime readiness");
        } else if (reply.op == control::Op::Ready && reply.fds.empty()) {
            return local;
        } else if (reply.op == control::Op::Error && !reply.data.empty()) {
            std::fprintf(stderr, "ntemu: %s\n", reply.data.c_str());
        } else {
            std::fputs("ntemu: unexpected runtime startup reply\n", stderr);
        }
    }
    ::close(local);
    finish();
    return -1;
} catch (const std::filesystem::filesystem_error& e) {
    std::fprintf(stderr, "ntemu: %s\n", e.what());
    return -1;
}

bool PrivateRuntime::reap() {
    bool success = true;
    if (child_ != -1) {
        int status;
        while (::waitpid(child_, &status, 0) < 0) {
            if (errno == EINTR) continue;
            std::perror("ntemu: wait for runtime");
            return false;
        }
        child_ = -1;
        success = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    if (!temporary_.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(temporary_, ec);
        if (ec) std::fprintf(stderr, "ntemu: remove %s: %s\n", temporary_.c_str(), ec.message().c_str());
        temporary_.clear();
    }
    return success;
}

bool PrivateRuntime::finish(bool cancel) {
    if (cancel && child_ > 0) ::kill(child_, SIGTERM);
    return reap();
}

}  // namespace nt
