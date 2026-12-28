#pragma once
#include "host.hpp"
#include <array>
#include <chrono>
#include <map>
#include <poll.h>
#include <vector>
#include <string>

namespace nt {
struct ServiceConfig;
using ServiceStatus = std::array<u32, 9>;

// Owned by the SCM host's attached thread, never by an RPC association.
class ServiceRuntime {
public:
    ServiceRuntime() = default;
    ServiceRuntime(const ServiceRuntime&) = delete;
    ServiceRuntime& operator=(const ServiceRuntime&) = delete;
    ~ServiceRuntime();
    int watch_fd() const { return watch_; }
    bool refresh();
    ServiceStatus status(const std::u16string& name, u32 type) const;
    u32 start(const ServiceConfig& config, bool demand);
    struct Process {
        std::u16string name;
        ServiceStatus status{};
        u32 pid = 0, command = 0;
        u64 dispatcher_nonce = 0;
        int exit_fd = -1;
        bool connected = false, registered = false;
        std::chrono::steady_clock::time_point deadline;
    };
    Process* find_process(u64 pid);
    void monitor(std::vector<pollfd>& waits);

private:
    struct Record {
        u64 generation = 0;
        u32 state = 1, pid = 0, exit_code = 0;
    };
    std::array<Record, std::size(endpoints)> records_{};
    std::map<std::u16string, Process> processes_;
    int watch_ = -1;
};
ServiceRuntime& service_runtime();
} // namespace nt
