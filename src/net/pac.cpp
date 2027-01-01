#include "pac.hpp"
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace nt {
namespace {
// The child reports 3 when no desktop resolver is available, so the caller
// can tell "no system proxy" apart from a failed lookup.
int run_worker(const std::string& url, std::string& result) {
    constexpr int worker_error = 12166, service_error = 12178;
    if (url.empty() || url.find('\0') != std::string::npos) return 87;
    std::error_code error;
    auto exe = std::filesystem::read_symlink("/proc/self/exe", error).parent_path() / "ntpac";
    if (error) return service_error;
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC)) return service_error;
    pid_t child = fork();
    if (!child) {
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(3);
        close_range(3, ~0u, 0);
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, nullptr);
        execl(exe.c_str(), "ntpac", "--desktop", url.c_str(), static_cast<char*>(nullptr));
        _exit(3);
    }
    close(pipefd[1]);
    char data[4096];
    ssize_t count;
    do count = read(pipefd[0], data, sizeof(data)); while (count < 0 && errno == EINTR);
    close(pipefd[0]);
    if (child < 0) return service_error;
    int status;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return service_error;
    if (!WIFEXITED(status)) return worker_error;
    if (WEXITSTATUS(status) == 3) return service_error;
    if (WEXITSTATUS(status) || count <= 0) return worker_error;
    result.assign(data, count);
    return 0;
}
}

std::string desktop_proxies(std::string_view url) {
    std::string result;
    auto status = run_worker(std::string(url), result);
    if (status && status != 12178) return "error";
    return result;
}
}
