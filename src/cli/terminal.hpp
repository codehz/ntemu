#pragma once

#include <signal.h>
#include <termios.h>

#include <cstddef>

namespace nt {

// One foreground launch in the single-threaded CLI. Original streams are borrowed.
class Terminal {
public:
    Terminal() = default;
    Terminal(const Terminal&) = delete;
    Terminal& operator=(const Terminal&) = delete;
    ~Terminal();

    bool prepare(int (&streams)[3]);
    void release_slave();  // After passing streams via SCM_RIGHTS.
    bool wait(int sock);   // Leaves the control packet for the caller to receive.

private:
    bool resize();
    bool resume();
    bool suspend();
    bool handle_signal();
    void restore();

    int master_ = -1;
    int slave_ = -1;
    int input_ = -1;
    int output_ = -1;
    int signals_ = -1;
    sigset_t saved_mask_{};
    termios saved_{};
    bool raw_ = false;
    bool interrupt_ = false;
    char pending_[4096];
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
};

}  // namespace nt
