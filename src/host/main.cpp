#include "bootstrap.hpp"
#include <limits.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/random.h>
#include <fcntl.h>
#include <filesystem>
#include <unistd.h>

#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <stdexcept>
#include <string>
#include <vector>

#include "boot.hpp"
#include "kernel_client.hpp"
#include "host.hpp"
#include "fs.hpp"
#include "instance.hpp"
#include "log.hpp"
#include "console.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "gdi/font_wire.h"

using namespace nt;

extern "C" const u8 _binary_theme_host_pe_start[], _binary_theme_host_pe_end[];
extern "C" const u8 _binary_font_host_pe_start[], _binary_font_host_pe_end[];


static int font_host(const char* root) {
    is_font_host = true;
    // The socket was created by the spawning process. Check its credentials
    // after arming PDEATHSIG to cover parent exit during exec.
    ucred peer{};
    socklen_t len = sizeof(peer);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getsockopt(1, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
        peer.pid != getppid()) return 70;
    fs_init(root);
    AddressSpace::get().init();
    trap_init();
    BootSpec spec;
    spec.image = u"C:\\Windows\\System32\\fonthost.exe";
    spec.cmdline = spec.image;
    spec.cwd = u"C:\\Windows\\System32";
    spec.console_decided = true;  // stdout is the private server control socket.
    spec.image_fd = memfd_create("ntemu-font", MFD_CLOEXEC);
    auto size = _binary_font_host_pe_end - _binary_font_host_pe_start;
    if (spec.image_fd < 0 || write(spec.image_fd, _binary_font_host_pe_start, size) != size) return 70;
    boot(spec);
}

static int theme_host(const char* root) {
    fs_init(root);
    AddressSpace::get().init();
    trap_init();
    BootSpec spec;
    spec.image = spec.cmdline = u"C:\\Windows\\System32\\themehost.exe";
    spec.cwd = u"C:\\Windows\\System32";
    spec.console_decided = true;
    spec.image_fd = ::memfd_create("ntemu-theme", MFD_CLOEXEC);
    auto size = _binary_theme_host_pe_end - _binary_theme_host_pe_start;
    if (spec.image_fd < 0 || ::write(spec.image_fd, _binary_theme_host_pe_start, size) != size) return 70;
    boot(spec);
}

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 1) {
        HostBootstrap info;
        if (!read_bootstrap(info)) return 70;
        host_boot_id = info.boot;
        diagnostic_fd = 5;
        if (::fcntl(diagnostic_fd, F_SETFD, FD_CLOEXEC)) return 70;
        g_verbose = info.log;
        if (!std::strcmp(info.role, "console") || !std::strcmp(info.role, "console-tty")) {
            if (info.pid || info.auth || info.console[0] != '/') return 70;
            return run_console_host(info.console, !std::strcmp(info.role, "console") ? "hidden" : "tty", info.log);
        }
        if (info.console[0]) return 70;
        bool worker = !std::strcmp(info.role, "font") || !std::strcmp(info.role, "theme");
        if (worker ? (info.pid || info.auth) : (!info.pid || !info.auth)) return 70;
        if (!std::strcmp(info.role, "font")) return font_host(info.root);
        if (!std::strcmp(info.role, "theme")) return theme_host(info.root);
        if (*info.role && std::strcmp(info.role, "application") && std::strcmp(info.role, "csr")) return 70;
        fs_init(info.root);
        if (!std::strcmp(info.role, "csr")) return run_csr_host(info.pid, info.auth);
        ::prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
        AddressSpace::get().init();
        trap_init();
        boot_child(info.pid, info.auth, !std::strcmp(info.role, "application"));
    }
    // External terminal servers may close inherited descriptors and reparent
    // the command. This entry point cannot start a PE or hidden host.
    if (argc == 4 && !std::strcmp(argv[1], "--terminal-console") && argv[2][0] == '/' &&
        std::strlen(argv[2]) < sizeof(sockaddr_un::sun_path) && ::isatty(0)) {
        int log = 0;
        auto end = argv[3] + std::strlen(argv[3]);
        auto [ptr, ec] = std::from_chars(argv[3], end, log);
        if (ec != std::errc{} || ptr != end || log < 0) return 70;
        return run_console_host(argv[2], "tty", log);
    }
    return 70;
}
