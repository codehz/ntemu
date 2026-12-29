// ntemu: runs an x86_64 Windows program natively on Linux/x86_64, with this process
// standing in for the NT kernel.
#include <limits.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "boot.hpp"
#include "host.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "server.hpp"
#include "console.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "gdi/font_wire.h"

using namespace nt;

static void usage() {
    std::fprintf(stderr,
                 "usage: ntemu [options] PROGRAM [ARGS...]\n"
                 "  --root DIR     Windows root directory (contains Windows/System32); drive C:\n"
                 "  --cwd PATH     current directory (default C:\\)\n"
                 "  --log N        log level: 0 quiet, 1 info (default), 2 syscalls, 3 verbose\n"
                 "  -v, -vv        same as --log 2 / --log 3\n"
                 "PROGRAM is a host path (reachable as drive Z:) or a Windows path.\n"
                 "Environment: NTEMU_ROOT, NTEMU_LOG, NTEMU_THEME=1 (enable Aero on server startup),\n"
                 "             NTEMU_FRAME=basic|composited (Aero only, default basic).\n");
    std::exit(2);
}

static bool host_file(const std::string& p) {
    struct stat sb;
    return stat(p.c_str(), &sb) == 0 && S_ISREG(sb.st_mode);
}

extern "C" const u8 _binary_theme_host_pe_start[], _binary_theme_host_pe_end[];
extern "C" const u8 _binary_font_host_pe_start[], _binary_font_host_pe_end[];

namespace nt {
bool is_font_host = false;
}

static int font_host(const char* root) {
    is_font_host = true;
    // The socket was created by the spawning process. Check its credentials
    // after arming PDEATHSIG to cover parent exit during exec.
    ucred peer{};
    socklen_t len = sizeof(peer);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getsockopt(0, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
        peer.pid != getppid()) return 70;
    struct stat sb;
    if (fstat(3, &sb) || sb.st_size != static_cast<off_t>(sizeof(FontMessage))) return 70;
    fs_init(root);
    auto& vm = AddressSpace::get();
    vm.init();
    u64 address = 0;
    if (!ok(vm.map_view(address, sizeof(FontMessage), MEM_MAPPED, PAGE_READWRITE, 3, 0, true, nullptr))) return 70;
    close(3);
    trap_init();
    BootSpec spec;
    spec.image = u"C:\\Windows\\System32\\fonthost.exe";
    spec.cmdline = command_line({spec.image, widen(std::to_string(address))});
    spec.cwd = u"C:\\Windows\\System32";
    spec.console_decided = true;  // Default std handles wrap host descriptors 0, 1 and 2.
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
    if (argc >= 2 && std::string(argv[1]) == "--system-process") {
        char root[PATH_MAX];
        if (argc != 7 || !realpath(argv[5], root)) return 70;
        fs_init(root);
        g_verbose = std::atoi(argv[6]);
        for (auto id : {Identity::System, Identity::LocalService, Identity::NetworkService})
            if (!std::strcmp(argv[2], kind(id)))
                return run_host(id, std::strtoull(argv[3], nullptr, 10), std::strtoull(argv[4], nullptr, 10));
        return 70;
    }
    if (argc >= 2 && std::string(argv[1]) == "--server") {
        const char* root = argc >= 4 ? argv[3] : std::getenv("NTEMU_ROOT");
        char canonical[PATH_MAX];
        if (argc < 3 || !realpath(root && *root ? root : "rootfs", canonical)) return 2;
        return run_server(argv[2], canonical);
    }
    if (argc >= 4 && std::string(argv[1]) == "--console-host") {
        return run_console_host(argv[2], argv[3], argc >= 5 ? std::atoi(argv[4]) : 1);
    }
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
#ifndef PR_SET_PTRACER_ANY
#define PR_SET_PTRACER_ANY ((unsigned long)-1)
#endif
    ::prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    if (argc == 3 && !std::strcmp(argv[1], "--font-host")) return font_host(argv[2]);
    if (argc == 3 && !std::strcmp(argv[1], "--theme-host")) return theme_host(argv[2]);
    if (argc >= 6 && std::string(argv[1]) == "--child") {
        signal(SIGPIPE, SIG_IGN);
        g_verbose = std::atoi(argv[5]);
        char rbuf[PATH_MAX];
        if (!realpath(argv[4], rbuf)) {
            std::fprintf(stderr, "fatal: Windows root '%s' not found\n", argv[4]);
            return 70;
        }
        fs_init(rbuf);
        AddressSpace::get().init();
        trap_init();
        u64 pid = std::strtoull(argv[2], nullptr, 10);
        u64 auth = std::strtoull(argv[3], nullptr, 10);
        boot_child(pid, auth);
    }
    if (const char* e = std::getenv("NTEMU_LOG")) g_verbose = std::atoi(e);
    std::string root;
    if (const char* e = std::getenv("NTEMU_ROOT")) root = e;
    std::string cwd;

    int i = 1;
    for (; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--help" || a == "-h") usage();
        if (a == "--root" && i + 1 < argc) {
            root = argv[++i];
        } else if (a == "--cwd" && i + 1 < argc) {
            cwd = argv[++i];
        } else if (a == "--log" && i + 1 < argc) {
            g_verbose = std::atoi(argv[++i]);
        } else if (a == "-v") {
            g_verbose = 2;
        } else if (a == "-vv") {
            g_verbose = 3;
        } else if (a == "--") {
            ++i;
            break;
        } else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "unknown option %s\n", a.c_str());
            usage();
        } else {
            break;
        }
    }
    if (i >= argc) usage();
    if (root.empty()) root = "rootfs";
    char rbuf[PATH_MAX];
    if (!realpath(root.c_str(), rbuf)) {
        std::fprintf(stderr, "fatal: Windows root '%s' not found\n", root.c_str());
        return 70;
    }
    fs_init(rbuf);
    AddressSpace::get().init();
    trap_init();

    std::string a0 = argv[i];
    std::u16string prog;
    if (a0.size() > 2 && a0[1] == ':') {
        prog = widen(a0);
    } else if (host_file(a0)) {
        char buf[PATH_MAX];
        std::string abs = realpath(a0.c_str(), buf) ? buf : a0;
        prog = host_to_dos(abs);
    } else {
        prog = u"\\??\\C:\\Windows\\System32\\" + widen(a0);
        ResolvedPath rp;
        if (!ok(resolve_nt_path(prog, rp)) || !rp.exists) {
            std::u16string other = u"\\??\\C:\\Windows\\" + widen(a0);
            if (ok(resolve_nt_path(other, rp)) && rp.exists) prog = other;
        }
        if (ok(resolve_nt_path(prog, rp)) && rp.exists) prog = host_to_dos(rp.host);
    }
    std::vector<std::u16string> args;
    std::u16string image_dos = prog.rfind(u"\\??\\", 0) == 0 ? prog.substr(4) : prog;
    args.push_back(image_dos);
    for (int k = i + 1; k < argc; ++k) args.push_back(widen(argv[k]));

    BootSpec spec;
    spec.image = prog;
    spec.cmdline = command_line(args);
    spec.cwd = cwd.empty() ? u"C:\\" : widen(cwd);
    boot(spec);
}
