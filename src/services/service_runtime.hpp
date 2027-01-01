#pragma once
#include "host.hpp"
#include <array>
#include <chrono>
#include <memory>
#include <optional>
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
    struct Activation {
        std::optional<u32> error;
        u64 generation = 0;
        int fd = -1;
        size_t endpoint;
        std::chrono::steady_clock::time_point deadline;
        ~Activation();
    };
    u32 start(const ServiceConfig& config, bool demand, std::shared_ptr<Activation>& pending);
    void retain(const std::u16string& name);
    void release(const std::u16string& name);
    u32 check_delete(const std::u16string& name);
    u32 mark_delete(const std::u16string& name);
    struct Instance {
        std::u16string name;
        ServiceStatus status{0, 1};
        size_t handles = 0;
        bool deleting = false;
        u64 generation = 0;
        std::shared_ptr<Activation> activation;
        // Dispatcher state belongs only to an attached PE process.
        u32 pid = 0, command = 0;
        u64 dispatcher_nonce = 0;
        int exit_fd = -1;
        bool connected = false, registered = false, stop_requested = false;
        bool split_host = false;
        bool request_stop();
        std::chrono::steady_clock::time_point deadline;
    };
    Instance* find_process(u64 pid);
    bool monitor(std::vector<pollfd>& waits);

private:
    void advance(Instance& instance, std::vector<pollfd>& waits);
    void finish_delete(const std::u16string& key);
    std::map<std::u16string, Instance> instances_;
    int watch_ = -1;
    bool drain_ = false;
};
ServiceRuntime& service_runtime();
} // namespace nt
