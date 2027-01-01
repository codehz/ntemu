#include "host_spawn.hpp"
#include "bootstrap.hpp"
#include "companion.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <string_view>
#include <vector>

namespace nt::server {
namespace {

int launch(pid_t& child, const char* exe, posix_spawnattr_t& attr, posix_spawn_file_actions_t& actions,
           const int (&sources)[6], char* const* terminal) {
    sigset_t mask, defaults;
    sigemptyset(&mask);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGTERM);
    sigaddset(&defaults, SIGINT);
    int err = posix_spawnattr_setsigmask(&attr, &mask);
    if (!err) err = posix_spawnattr_setsigdefault(&attr, &defaults);
    if (!err) err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK |
                                                   POSIX_SPAWN_SETSIGDEF);
    int count = terminal ? 3 : 6;
    for (int dst = 0; !err && dst < count; ++dst) {
        if (sources[dst] >= 0)
            err = posix_spawn_file_actions_adddup2(&actions, sources[dst], dst);
        else if (dst == 3)
            err = posix_spawn_file_actions_addclose(&actions, dst);
        else
            err = posix_spawn_file_actions_addopen(&actions, dst, "/dev/null", O_RDWR, 0);
    }
    if (!err) err = posix_spawn_file_actions_addclosefrom_np(&actions, count);
    if (err) return err;
    char name[] = "ntemu-host";
    char* argv[] = {name, nullptr};
    // No shell, manager, loader or activation credentials in PE hosts.
    // Freeze the approved Linux integration variables once per boot.
    static auto environment = [] {
        std::vector<char*> vars;
        for (char** p = environ; *p; ++p) {
            std::string_view entry(*p);
            auto key = entry.substr(0, entry.find('='));
            if (key.starts_with("LC_")) vars.push_back(*p);
            else for (auto allowed : {"HOME", "USER", "PATH", "LANG", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
                    "GSETTINGS_BACKEND",
                    "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS",
                    "TERMINAL", "TERM", "SSL_CERT_FILE", "GIO_USE_PROXY_RESOLVER", "REQUEST_METHOD",
                    "http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                    "NTEMU_ROOT", "NTEMU_INSTANCE", "NTEMU_COLOR_MODE", "NTEMU_FRAME", "NTEMU_DPI_MODE", "NTEMU_TERMINAL",
                    "NTEMU_HOST_DRAG", "NTEMU_WAYLAND_CLIPBOARD", "NTEMU_X11_CLIPBOARD"}) {
                if (key == allowed) { vars.push_back(*p); break; }
            }
        }
        vars.push_back(nullptr);
        return vars;
    }();
    if (terminal) return posix_spawnp(&child, terminal[0], &actions, &attr, terminal, environment.data());
    return posix_spawn(&child, exe, &actions, &attr, argv, environment.data());
}

pid_t spawn(const std::string& exe, const int (&sources)[6], char* const* terminal = nullptr) {
    pid_t child = -1;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t actions;
    int err = posix_spawnattr_init(&attr);
    if (!err) {
        err = posix_spawn_file_actions_init(&actions);
        if (!err) {
            err = launch(child, exe.c_str(), attr, actions, sources, terminal);
            posix_spawn_file_actions_destroy(&actions);
        }
        posix_spawnattr_destroy(&attr);
    }
    if (err) {
        errno = err;
        return -1;
    }
    return child;
}

struct TemporaryFds {
    int bootstrap = -1;
    int saved[5] = {-1, -1, -1, -1, -1};

    ~TemporaryFds() {
        for (int fd : saved) if (fd >= 0) ::close(fd);
        if (bootstrap >= 0) ::close(bootstrap);
    }
};

}  // namespace

pid_t spawn_host(pid_t parent, uint64_t boot, uint64_t pid, uint64_t auth, const char* role,
                 const std::string& root, int log, int input, int output, int error, int environment, int diagnostic,
                 const std::string& console) {
    HostBootstrap data{parent, boot, pid, auth, log, {}, {}, {}};
    if (!role) role = "";
    size_t length = strnlen(role, sizeof(data.role));
    if (length == sizeof(data.role) || root.size() >= sizeof(data.root) || console.size() >= sizeof(data.console)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (root.find('\0') != std::string::npos || console.find('\0') != std::string::npos) {
        errno = EINVAL;
        return -1;
    }
    std::memcpy(data.role, role, length);
    std::memcpy(data.root, root.data(), root.size());
    std::memcpy(data.console, console.data(), console.size());

    int sources[] = {input, output, error, environment, -1, diagnostic};
    // Reject stale descriptors before memfd_create can reuse their numbers.
    for (int fd : sources) if (fd >= 0 && ::fcntl(fd, F_GETFD) < 0) return -1;
    auto exe = companion("ntemu-host");
    TemporaryFds fds;
    fds.bootstrap = ::memfd_create("ntemu-bootstrap", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fds.bootstrap < 0) return -1;
    ssize_t written = ::pwrite(fds.bootstrap, &data, sizeof(data), 0);
    if (written != sizeof(data)) {
        if (written >= 0) errno = EIO;
        return -1;
    }
    if (::fcntl(fds.bootstrap, F_ADD_SEALS, kBootstrapSeals) < 0) return -1;
    sources[4] = fds.bootstrap;

    // Actions run in destination order. Save only sources overwritten by an
    // earlier action, including the bootstrap if a low descriptor was free.
    for (int dst = 0; dst < 6; ++dst) {
        int src = sources[dst];
        if (src < 0 || src >= dst) continue;
        int& saved = fds.saved[src];
        if (saved < 0) saved = ::fcntl(src, F_DUPFD_CLOEXEC, 6);
        if (saved < 0) return -1;
        sources[dst] = saved;
    }

    return spawn(exe, sources);
}

pid_t spawn_terminal(const std::string& sock, int log, std::string& error) {
    auto setting = [](const char* key) {
        auto value = std::getenv(key);
        return value && *value ? value : nullptr;
    };
    const char* term = setting("NTEMU_TERMINAL");
    if (!term) {
        if (!setting("WAYLAND_DISPLAY") && !setting("DISPLAY")) {
            error = "no graphical display available";
            return -1;
        }
        auto available = [](const char* name) {
            return name && (!::access(name, X_OK) || !::access((std::string("/usr/bin/") + name).c_str(), X_OK));
        };
        term = setting("TERMINAL");
        if (!available(term)) {
            term = nullptr;
            for (auto name : {"foot", "alacritty", "kitty", "xterm", "gnome-terminal"}) {
                if (available(name)) { term = name; break; }
            }
        }
        if (!term) {
            error = "no terminal emulator found";
            return -1;
        }
    }
    std::string program(term), path(sock), level = std::to_string(log);
    auto exe = companion("ntemu-host");
    auto base = program.substr(program.find_last_of('/') + 1);
    char dash[] = "--", exec[] = "-e", role[] = "--terminal-console";
    char* argv[] = {program.data(), base.find("gnome-terminal") != base.npos ? dash : exec,
                    exe.data(), role, path.data(), level.data(), nullptr};
    int sources[] = {-1, -1, -1, -1, -1, -1};
    auto pid = spawn(exe, sources, argv);
    if (pid < 0) error = std::strerror(errno);
    return pid;
}

}  // namespace nt::server
