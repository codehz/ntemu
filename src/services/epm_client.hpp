#pragma once
#include "nt.hpp"
#include <chrono>
#include <poll.h>
#include <vector>

namespace nt {
// Owns SCM's local EPM association and the registration tied to its lifetime.
class EpmClient {
    const bool dns_;
    enum class Phase { Idle, Connect, Bind, Insert, Registered, Failed };
    using Clock = std::chrono::steady_clock;
    Phase phase_ = Phase::Idle;
    u32 mapper_ = 0, transaction_ = 0;
    u64 port_ = 0;
    int fd_ = -1;
    Clock::time_point deadline_{};

    void close_port();
    bool submit(struct Ipc& io);
    bool connect();
    bool advance();
public:
    explicit EpmClient(bool dns = false) : dns_(dns) {}
    EpmClient(const EpmClient&) = delete;
    ~EpmClient();
    void monitor(u32 mapper, bool demand, std::vector<pollfd>& waits);
    bool active() const { return port_ != 0; }
    bool pending() const { return fd_ >= 0; }
};
} // namespace nt
