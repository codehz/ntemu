#pragma once
#include "host.hpp"
#include "service_config.hpp"
#include <array>
#include <chrono>
#include <memory>
#include <optional>
#include <map>
#include <poll.h>
#include <vector>
#include <string>

namespace nt {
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
        size_t endpoint = 0;
        std::chrono::steady_clock::time_point deadline;
        // PE starts wait for their direct dependencies; each dependency
        // is started once and owns its own activation and dispatcher.
        struct Dependency {
            std::u16string name;
            u32 pid;
            std::shared_ptr<Activation> pending;
        };
        std::vector<Dependency> dependencies;
        ServiceConfig target;
        std::u16string target_image, target_args;
        u32 target_account = 0;
        ~Activation();
    };
    u32 start(const ServiceConfig& config, bool demand, std::shared_ptr<Activation>& pending);
    void retain(const std::u16string& name);
    void release(const std::u16string& name);
    u32 check_delete(const std::u16string& name);
    u32 mark_delete(const std::u16string& name);
    u32 state_name(const std::u16string& name, u64& result);
    struct Instance {
        std::u16string name;
        ServiceStatus status{0, 1};
        size_t handles = 0;
        bool deleting = false;
        bool planning = false;
        u64 generation = 0;
        u64 notification = 0;
        u32 published = 0;
        bool publish();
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
    bool monitor(std::vector<pollfd>& waits, bool& busy);

private:
    void advance(Instance& instance, std::vector<pollfd>& waits);
    void advance_dependencies(Instance& instance);
    u32 start_dependencies(const ServiceConfig& config, std::vector<Activation::Dependency>& dependencies);
    u32 prepare_pe(const ServiceConfig& config, std::u16string& image, std::u16string& args, u32& account);
    u32 launch_pe(Instance& instance, const ServiceConfig& config, const std::u16string& image,
                  const std::u16string& args, u32 account);
    void finish_delete(const std::u16string& key);
    std::map<std::u16string, Instance> instances_;
    int watch_ = -1;
    bool drain_ = false;
    unsigned depth_ = 0;
};
ServiceRuntime& service_runtime();
} // namespace nt
