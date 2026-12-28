#pragma once
#include "host.hpp"
#include <array>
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

private:
    struct Record {
        u64 generation = 0;
        u32 state = 1, pid = 0, exit_code = 0;
    };
    std::array<Record, std::size(endpoints)> records_{};
    int watch_ = -1;
};
ServiceRuntime& service_runtime();
} // namespace nt
