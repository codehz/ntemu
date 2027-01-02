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

#include <poll.h>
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
#include "control.hpp"
#include "terminal_bridge.hpp"
#include "terminal_launch.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "gdi/font_wire.h"

using namespace nt;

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

static bool local_peer(int fd) {
    ucred peer{};
    socklen_t size = sizeof(peer);
    return !getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) && peer.uid == geteuid();
}

// Only this short-lived helper waits for the terminal emulator. The Runtime
// dispatcher must stay available for the guest's own bootstrap RPCs.
static int handoff_terminal() {
    pollfd wait[] = {{0, POLLIN, 0}, {3, 0, 0}};
    if (poll(wait, 2, 10000) <= 0 || !(wait[0].revents & POLLIN)) return 70;
    int peer = accept4(0, nullptr, nullptr, SOCK_CLOEXEC);
    if (peer < 0 || !local_peer(peer)) return 70;
    int streams[] = {2, 3, 5};
    return control::send(peer, control::Op::Ready, 0, 0, 0, {}, streams) ? 0 : 70;
}

static int external_terminal(const char* endpoint) {
    sockaddr_un addr;
    if (!terminal_address(addr, endpoint) || !isatty(0) || !isatty(1)) return 70;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) || !local_peer(fd)) return 70;
    control::Packet packet;
    if (!control::receive(fd, packet) || packet.op != control::Op::Ready || packet.fds.size() != 3) return 70;
    close(fd);
    return run_terminal_bridge(0, 1, packet.fds[0], packet.fds[1], packet.fds[2]);
}

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 1) {
        HostBootstrap info;
        if (!read_bootstrap(info)) return 70;
        host_boot_id = info.boot;
        if (info.console[0]) return 70;
        // VT-only roles reuse the guest error, environment and diagnostic
        // slots for input, output and resize. Never log into those pipes.
        if (!std::strcmp(info.role, "vt-tty") || !std::strcmp(info.role, "vt-handoff")) {
            if (info.pid || info.auth) return 70;
            if (!std::strcmp(info.role, "vt-handoff")) return handoff_terminal();
            return run_terminal_bridge(isatty(0) ? 0 : -1, isatty(1) ? 1 : -1, 2, 3, 5);
        }
        diagnostic_fd = 5;
        if (::fcntl(diagnostic_fd, F_SETFD, FD_CLOEXEC)) return 70;
        g_verbose = info.log;
        bool worker = !std::strcmp(info.role, "font");
        if (worker ? (info.pid || info.auth) : (!info.pid || !info.auth)) return 70;
        if (!std::strcmp(info.role, "font")) return font_host(info.root);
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
    if (argc == 3 && !std::strcmp(argv[1], "--terminal-vt")) return external_terminal(argv[2]);
    return 70;
}
