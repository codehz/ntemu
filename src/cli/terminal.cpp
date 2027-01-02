#include "terminal.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>

namespace nt {
namespace {

bool set_mode(int fd, const termios& mode) {
    while (::tcsetattr(fd, TCSANOW, &mode) < 0) {
        if (errno != EINTR) return false;
    }
    return true;
}

bool failed(int error) {
    errno = error;
    return false;
}

}  // namespace

Terminal::~Terminal() {
    int error = errno;
    restore();
    release_slave();
    if (master_ >= 0) ::close(master_);
    if (output_ >= 0) ::close(output_);
    if (signals_ >= 0) {
        ::close(signals_);
        ::sigprocmask(SIG_SETMASK, &saved_mask_, nullptr);
    }
    errno = error;
}

bool Terminal::prepare(int (&streams)[3]) {
    bool tty[3];
    for (int i = 0; i < 3; ++i) tty[i] = ::isatty(streams[i]);
    if (!tty[0] && !tty[1] && !tty[2]) return true;

    if (tty[0]) {
        input_ = streams[0];
        if (::tcgetattr(input_, &saved_) < 0) return false;
    }
    if (tty[1] || tty[2]) {
        // A single PTY merges terminal output. Never write it to a redirected stdout.
        // Reopen rather than setting O_NONBLOCK on the shell's file description.
        char path[64];
        std::snprintf(path, sizeof(path), "/proc/self/fd/%d", streams[tty[1] ? 1 : 2]);
        output_ = ::open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
        if (output_ < 0) return false;
    }

    master_ = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (master_ < 0 || ::grantpt(master_) < 0 || ::unlockpt(master_) < 0) return false;
    slave_ = ::ioctl(master_, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (slave_ < 0) return false;

    // No echo or signal processing before the console host starts. Leave output
    // processing to the outer tty so newlines aren't translated twice.
    termios mode;
    if (::tcgetattr(slave_, &mode) < 0) return false;
    ::cfmakeraw(&mode);
    if (!set_mode(slave_, mode)) return false;

    sigset_t mask;
    ::sigemptyset(&mask);
    for (int sig : {SIGWINCH, SIGTSTP, SIGCONT, SIGHUP, SIGTERM, SIGQUIT}) ::sigaddset(&mask, sig);
    if (input_ >= 0) ::sigaddset(&mask, SIGINT);
    int fd = ::signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (fd < 0) return false;
    if (::sigprocmask(SIG_BLOCK, &mask, &saved_mask_) < 0) {
        ::close(fd);
        return false;
    }
    signals_ = fd;
    if (!resume()) return false;
    for (int i = 0; i < 3; ++i) {
        if (tty[i]) streams[i] = slave_;
    }
    return true;
}

void Terminal::release_slave() {
    if (slave_ >= 0) ::close(slave_);
    slave_ = -1;
}

bool Terminal::resize() {
    if (master_ < 0) return true;
    winsize size{};
    return ::ioctl(output_ >= 0 ? output_ : input_, TIOCGWINSZ, &size) == 0 &&
           ::ioctl(master_, TIOCSWINSZ, &size) == 0;
}

bool Terminal::resume() {
    if (!resize()) return false;
    if (input_ < 0) return true;
    // Forward CR and Ctrl-C as bytes; ConPTY already emits CR/LF pairs.
    termios mode = saved_;
    mode.c_lflag &= ~(ICANON | ECHO | IEXTEN | ISIG);
    mode.c_iflag &= ~(ICRNL | IXON | IXOFF);
    mode.c_oflag &= ~OPOST;
    mode.c_cc[VMIN] = 1;
    mode.c_cc[VTIME] = 0;
    if (!set_mode(input_, mode)) return false;
    raw_ = true;
    return true;
}

void Terminal::restore() {
    if (raw_ && set_mode(input_, saved_)) raw_ = false;
}

bool Terminal::suspend() {
    restore();
    if (raw_) return false;
    // SIGTSTP is blocked for signalfd. SIGSTOP stops us synchronously until SIGCONT.
    return ::raise(SIGSTOP) == 0 && resume();
}

bool Terminal::handle_signal() {
    signalfd_siginfo info{};
    if (::read(signals_, &info, sizeof(info)) < 0) return errno == EINTR || errno == EAGAIN;
    switch (info.ssi_signo) {
        case SIGWINCH: return resize();
        case SIGTSTP: return suspend();
        case SIGCONT: return resume();
        case SIGINT:
            interrupt_ = true;
            return true;
        default: return failed(EINTR);  // HUP/TERM/QUIT: unwind and hang up the PTY.
    }
}

bool Terminal::wait(int sock) {
    if (sock < 0) return failed(EBADF);
    char output[4096];
    std::size_t first = 0, last = 0;
    bool ready = false;
    // Drain queued output before returning Exit, but don't let a still-running
    // writer starve a control packet. Linux PTY queues fit within this budget.
    std::size_t drain = 64 * 1024;
    for (;;) {
        if (interrupt_ && begin_ == end_) {
            pending_[0] = '\x03';
            begin_ = 0;
            end_ = 1;
            interrupt_ = false;
        }
        bool sending = first < last;
        bool writing = begin_ < end_;
        short events = sending ? 0 : POLLIN;
        if (writing && !ready) events |= POLLOUT;
        pollfd fds[] = {
            {ready ? -1 : sock, POLLIN, 0},
            {signals_, POLLIN, 0},
            {events ? master_ : -1, events, 0},
            {writing || ready ? -1 : input_, POLLIN, 0},
            {sending ? output_ : -1, POLLOUT, 0},
        };
        int count = ::poll(fds, 5, ready && !sending ? 0 : -1);
        if (count < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (!count) return true;
        for (auto& fd : fds) {
            if (fd.revents & POLLNVAL) return failed(EBADF);
        }
        if (fds[1].revents && !handle_signal()) return false;
        if (fds[0].revents & POLLIN) ready = true;
        else if (fds[0].revents) return failed(ECONNRESET);

        if (fds[4].revents) {
            ssize_t n = ::write(output_, output + first, last - first);
            if (n > 0) first += n;
            else if (errno != EINTR && errno != EAGAIN) return false;
        }
        if (!sending && (fds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = ::read(master_, output, sizeof(output));
            if (n > 0) {
                first = 0;
                last = output_ >= 0 ? n : 0;
                if (ready) drain = static_cast<std::size_t>(n) < drain ? drain - n : 0;
            } else if (n == 0 || errno == EIO) {
                // The last slave may close before the supervisor sends Exit.
                restore();
                if (raw_) return false;
                ::close(master_);
                master_ = input_ = -1;
            } else if (errno != EINTR && errno != EAGAIN) return false;
        }
        if (ready && first == last && (!drain || master_ < 0)) return true;
        if (ready || master_ < 0) continue;
        if (fds[3].revents) {
            ssize_t n = ::read(input_, pending_, sizeof(pending_));
            if (n == 0) return failed(EIO);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                return false;
            }
            begin_ = end_ = 0;
            for (ssize_t i = 0; i < n; ++i) {
                if (saved_.c_cc[VSUSP] != _POSIX_VDISABLE &&
                    static_cast<cc_t>(pending_[i]) == saved_.c_cc[VSUSP]) {
                    if (!suspend()) return false;
                } else {
                    pending_[end_++] = pending_[i];
                }
            }
        }
        if (fds[2].revents & POLLOUT) {
            ssize_t n = ::write(master_, pending_ + begin_, end_ - begin_);
            if (n > 0) begin_ += n;
            else if (errno != EINTR && errno != EAGAIN && errno != EIO) return false;
        }
    }
}

}  // namespace nt
