#pragma once
#include "nt.hpp"
#include <array>
#include <chrono>
#include <poll.h>
#include <vector>
#include "host.hpp"

namespace nt {
class ServiceRuntime;

// One SCM-side startup per interface, independent of the number of EPM
// clients. A closed reply channel means activation failed, never a PID.
class ServiceDemands {
    struct Start {
        std::vector<int> replies;
        u32 pid = 0;
        std::chrono::steady_clock::time_point deadline;
        void finish(u32 result);
    };
    std::array<Start, std::size(service_interfaces)> starts_;
    int channel_ = -1;
public:
    bool listen();
    bool monitor(ServiceRuntime& runtime, std::vector<pollfd>& waits);
    ~ServiceDemands();
};
} // namespace nt
