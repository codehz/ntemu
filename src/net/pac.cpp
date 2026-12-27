#include "pac.hpp"
#include "proxy.hpp"
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace nt {
namespace {
u32 run_worker(const char* mode, const std::string& url, std::string& result) {
    constexpr u32 bad_script = 12166, download_failed = 12167, service_error = 12178;
    if (url.empty() || url.find('\0') != url.npos) return 87;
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
        execl(exe.c_str(), "ntpac", mode, url.c_str(), static_cast<char*>(nullptr));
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
    if (!WIFEXITED(status)) return bad_script;
    if (WEXITSTATUS(status) == 3) return service_error;
    if (WEXITSTATUS(status) == 2) return download_failed;
    if (WEXITSTATUS(status) || count <= 0) return bad_script;
    result.assign(data, count);
    return 0;
}
}

std::string desktop_proxies(std::string_view url) {
    std::string result;
    auto status = run_worker("--desktop", std::string(url), result);
    if (status && status != 12178) return "error";
    return result;
}

u32 resolve_pac(std::u16string_view pac_url, std::u16string_view target_url, std::u16string& result) {
    if (pac_url.empty() || pac_url.find(u'\0') != pac_url.npos || pac_url == u"--desktop") return 87;
    auto pac = narrow(std::u16string(pac_url));
    std::string output;
    auto status = run_worker(pac.c_str(), narrow(std::u16string(target_url)), output);
    if (!status) result = widen(output);
    return status;
}
}
