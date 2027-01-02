#include "terminal_bridge.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <chrono>
#include <cstdio>
#include <initializer_list>

namespace nt {
namespace {

bool retry() {
    return errno == EINTR || errno == EAGAIN;
}

struct Signals {
    int fd = -1;
    sigset_t saved{};
    struct sigaction pipe_action{};

    bool prepare() {
        sigset_t mask;
        ::sigemptyset(&mask);
        for (int sig : {SIGWINCH, SIGTSTP, SIGCONT, SIGINT, SIGQUIT, SIGHUP, SIGTERM}) {
            ::sigaddset(&mask, sig);
        }
        if (::sigprocmask(SIG_BLOCK, &mask, &saved) < 0) return false;
        struct sigaction ignore{};
        ignore.sa_handler = SIG_IGN;
        ::sigemptyset(&ignore.sa_mask);
        if (::sigaction(SIGPIPE, &ignore, &pipe_action) < 0) {
            ::sigprocmask(SIG_SETMASK, &saved, nullptr);
            return false;
        }
        fd = ::signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
        if (fd < 0) {
            ::sigaction(SIGPIPE, &pipe_action, nullptr);
            ::sigprocmask(SIG_SETMASK, &saved, nullptr);
            return false;
        }
        return true;
    }

    ~Signals() {
        if (fd < 0) return;
        ::close(fd);
        ::sigaction(SIGPIPE, &pipe_action, nullptr);
        ::sigprocmask(SIG_SETMASK, &saved, nullptr);
    }
};

struct TerminalEnd {
    int fd = -1;
    termios saved{};
    bool changed = false;

    bool prepare(int tty, int access) {
        if (tty == -1) return true;
        if (!::isatty(tty)) return false;
        // A dup would share O_NONBLOCK with the shell (or the CLI).
        char path[64];
        std::snprintf(path, sizeof(path), "/proc/self/fd/%d", tty);
        fd = ::open(path, access | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
        return fd >= 0;
    }

    bool set_mode(const termios& mode) {
        while (::tcsetattr(fd, TCSANOW, &mode) < 0) {
            if (errno != EINTR) return false;
        }
        return true;
    }

    bool resume(bool input) {
        if (fd < 0) return true;
        if (!changed && ::tcgetattr(fd, &saved) < 0) return false;
        termios mode = saved;
        if (input) {
            ::cfmakeraw(&mode);
            mode.c_iflag &= ~IXOFF;
            mode.c_oflag = saved.c_oflag;
        } else {
            // ConPTY already emits CR/LF. Do not apply ONLCR a second time.
            mode.c_oflag &= ~OPOST;
        }
        if (!set_mode(mode)) return false;
        changed = true;
        return true;
    }

    bool restore() {
        if (changed && !set_mode(saved) && errno != EIO) return false;
        changed = false;
        return true;
    }

    ~TerminalEnd() {
        restore();
        if (fd >= 0) ::close(fd);
    }
};

struct Pending {
    char bytes[4096];
    size_t first = 0;
    size_t last = 0;

    bool empty() const { return first == last; }

    ssize_t receive(int fd) {
        ssize_t n = ::read(fd, bytes, sizeof(bytes));
        if (n > 0) {
            first = 0;
            last = n;
        }
        return n;
    }

    bool flush(int fd) {
        ssize_t n = ::write(fd, bytes + first, last - first);
        if (n < 0) return retry();
        first += n;
        return n > 0;
    }
};

// microsoft/terminal: winconpty.cpp::_ResizePseudoConsole sends three USHORTs;
// PtySignalInputThread.hpp defines ResizeWindow = 8 followed by sx, sy.
struct Resize {
    uint16_t signal = 8;
    uint16_t columns = 0;
    uint16_t rows = 0;
};
static_assert(sizeof(Resize) == 6 && std::endian::native == std::endian::little);

struct Window {
    Resize packet;
    size_t offset = sizeof(packet);

    bool pending() const { return offset < sizeof(packet); }

    void update(int output, int input) {
        // Never replace the tail of an in-flight packet.
        if (pending() && offset) return;
        for (int fd : {output, input}) {
            winsize ws{};
            if (fd < 0 || ::ioctl(fd, TIOCGWINSZ, &ws) < 0 || !ws.ws_col || !ws.ws_row) continue;
            auto x = std::min<uint16_t>(ws.ws_col, INT16_MAX);
            auto y = std::min<uint16_t>(ws.ws_row, INT16_MAX);
            if (packet.columns != x || packet.rows != y) {
                packet.columns = x;
                packet.rows = y;
                offset = 0;
            }
            return;
        }
    }

    bool flush(int fd) {
        auto data = reinterpret_cast<const char*>(&packet);
        ssize_t n = ::write(fd, data + offset, sizeof(packet) - offset);
        if (n < 0) return retry();
        offset += n;
        return n > 0;
    }
};

int pump(TerminalEnd& input, TerminalEnd& output, int vt_in, int vt_out, int control, int signals) {
    Pending keys, display;
    Window window;
    bool interrupt = false;
    bool resize = true;
    using Clock = std::chrono::steady_clock;
    Clock::time_point next_check{};
    for (;;) {
        int timeout = -1;
        if (control >= 0) {
            auto now = Clock::now();
            if (resize || now >= next_check) {
                window.update(output.fd, input.fd);
                next_check = now + std::chrono::milliseconds(250);
                resize = false;
            }
            timeout = std::chrono::ceil<std::chrono::milliseconds>(next_check - now).count();
        }
        if (interrupt && keys.empty()) {
            keys.bytes[0] = '\x03';
            keys.first = 0;
            keys.last = 1;
            interrupt = false;
        }
        // One bounded transfer per ready direction. With a single writer,
        // POLLOUT on a Linux pipe admits at least PIPE_BUF (4096) bytes.
        pollfd fds[] = {
            {signals, POLLIN, 0},
            {display.empty() ? vt_out : -1, POLLIN, 0},
            {output.fd, static_cast<short>(display.empty() ? 0 : POLLOUT), 0},
            {input.fd, static_cast<short>(keys.empty() && vt_in >= 0 ? POLLIN : 0), 0},
            {keys.empty() ? -1 : vt_in, POLLOUT, 0},
            {window.pending() ? control : -1, POLLOUT, 0},
        };
        // A PTY slave passed by the CLI need not be our controlling terminal:
        // TIOCSWINSZ then changes its size without delivering us SIGWINCH.
        int count = ::poll(fds, 6, timeout);
        if (count < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        for (const auto& fd : fds) {
            if (fd.revents & POLLNVAL) return 1;
        }
        if ((fds[2].revents | fds[3].revents) & (POLLHUP | POLLERR)) return 0;
        if (fds[0].revents) {
            signalfd_siginfo info{};
            ssize_t n = ::read(signals, &info, sizeof(info));
            if (n < 0 && retry()) continue;
            if (n != sizeof(info)) return 1;
            switch (info.ssi_signo) {
                case SIGTSTP:
                    if (!output.restore() || !input.restore() || ::raise(SIGSTOP) != 0) return 1;
                    [[fallthrough]];
                case SIGCONT:
                    if (!input.resume(true) || !output.resume(false)) return 1;
                    [[fallthrough]];
                case SIGWINCH:
                    resize = true;
                    break;
                case SIGINT:
                    if (input.fd < 0 || vt_in < 0) return 128 + SIGINT;
                    interrupt = true;
                    break;
                default: return 128 + info.ssi_signo;
            }
            continue;
        }
        if (fds[5].revents && !window.flush(control)) {
            if (errno != EPIPE && errno != ECONNRESET) return 1;
            control = -1;
        }
        if (fds[2].revents && !display.flush(output.fd)) return errno == EIO ? 0 : 1;
        if (fds[1].revents) {
            // Read through POLLHUP. Even without a display, drain conhost's
            // stream so a redirected stdout never becomes a VT destination.
            ssize_t n = display.receive(vt_out);
            if (!n || (n < 0 && errno == ECONNRESET)) return 0;
            if (n < 0 && !retry()) return 1;
            if (output.fd < 0) display.first = display.last;
        }
        if (fds[3].revents) {
            ssize_t n = keys.receive(input.fd);
            if (!n || (n < 0 && errno == EIO)) return 0;
            if (n < 0 && !retry()) return 1;
        }
        if (fds[4].revents && !keys.flush(vt_in)) {
            // Input may close before the last screen update.
            if (errno != EPIPE && errno != ECONNRESET) return 1;
            vt_in = -1;
            interrupt = false;
            keys.first = keys.last;
        }
    }
}

}  // namespace

int run_terminal_bridge(int tty_in, int tty_out, int vt_in_write, int vt_out_read, int signal_write) {
    if ((tty_in < 0 && tty_out < 0) || vt_in_write < 0 || vt_out_read < 0 || signal_write < 0) return 1;
    Signals signals;
    TerminalEnd input, output;
    if (!signals.prepare() || !input.prepare(tty_in, O_RDONLY) || !output.prepare(tty_out, O_WRONLY)) return 1;
    // The two descriptors can refer to the same terminal. Save and modify in
    // order, then unwind in reverse before unblocking termination signals.
    if (!input.resume(true) || !output.resume(false)) return 1;
    int result = pump(input, output, vt_in_write, vt_out_read, signal_write, signals.fd);
    if (!output.restore() || !input.restore()) return 1;
    return result;
}

}  // namespace nt
