#include "service_runtime.hpp"
#include "kernel_client.hpp"
#include "service_config.hpp"
#include "service_management.hpp"
#include <poll.h>
#include <unistd.h>

namespace nt {
namespace {
constexpr u32 stopped = 1, running = 4, terminated = 1067;
size_t service_index(const std::u16string& name) {
    auto key = upcase(name);
    for (size_t i = 0; i < std::size(endpoints); ++i)
        if (!endpoints[i].service_name.empty() && key == endpoints[i].service_name) return i;
    return std::size(endpoints);
}
} // namespace

ServiceRuntime& service_runtime() {
    static ServiceRuntime runtime;
    return runtime;
}

ServiceRuntime::~ServiceRuntime() {
    if (watch_ >= 0) ::close(watch_);
}

bool ServiceRuntime::refresh() {
    if (watch_ >= 0) {
        pollfd event{watch_, POLLIN, 0};
        if (::poll(&event, 1, 0) == 0) return true;
        ::close(watch_);
        watch_ = -1;
    }
    // Snapshot and rearm are one broker operation. A replacement can publish
    // before the previous generation's exit has been observed by this thread.
    std::array<EndpointState, std::size(endpoints)> snapshot;
    if (!ok(client().watch_endpoints(snapshot, watch_))) return false;
    for (size_t i = 0; i < records_.size(); ++i) {
        auto& record = records_[i];
        auto [pid, generation] = snapshot[i];
        if (generation != record.generation || pid) {
            record = {generation, pid ? running : stopped, pid, 0};
        } else if (record.pid) {
            record = {generation, stopped, 0, terminated};
        }
    }
    return true;
}

ServiceStatus ServiceRuntime::status(const std::u16string& name, u32 type) const {
    size_t i = service_index(name);
    if (i == records_.size()) {
        auto it = processes_.find(upcase(name));
        if (it != processes_.end()) return it->second.status;
    }
    Record record = i == records_.size() ? Record{} : records_[i];
    return {type, record.state, 0, record.exit_code, 0, 0, 0, record.pid, 0};
}

ServiceRuntime::Process* ServiceRuntime::find_process(u64 pid) {
    for (auto& [key, process] : processes_)
        if (process.exit_fd >= 0 && process.pid == pid) return &process;
    return nullptr;
}

void ServiceRuntime::monitor(std::vector<pollfd>& waits) {
    for (auto& [key, process] : processes_) {
        if (process.exit_fd < 0) continue;
        pollfd exit{process.exit_fd, POLLIN, 0};
        if (::poll(&exit, 1, 0) <= 0) {
            if (process.status[1] != running && std::chrono::steady_clock::now() >= process.deadline) {
                client().terminate_service(process.pid);
                process.deadline = std::chrono::steady_clock::time_point::max();
                if (process.status[1] != stopped) process.status[3] = 1053;
            }
            waits.push_back(exit);
            continue;
        }
        ::close(process.exit_fd);
        process.exit_fd = -1;
        if (process.status[1] != stopped)
            process.status = {0x10, stopped, 0, process.status[3] ? process.status[3] : terminated};
        finish_service_delete(process.name);
    }
}

u32 ServiceRuntime::start(const ServiceConfig& config, bool demand) {
    auto index = service_index(config.name);
    if (index == records_.size()) {
        if (config.start == 4) return 1058;
        if (config.type != 0x10 || !config.dll.empty() ||
            (!config.account.empty() && upcase(config.account) != u"LOCALSYSTEM")) return 50;
        auto key = upcase(config.name);
        auto old = processes_.find(key);
        if (old != processes_.end() && old->second.exit_fd >= 0) return 1056;
        if (!config.dependencies.empty()) return 1068;
        Process process;
        process.name = config.name;
        auto s = client().launch_service(config.image, process.pid, process.exit_fd);
        if (!ok(s)) return s == st::OBJECT_NAME_NOT_FOUND ? 2 : 1053;
        process.status = {0x10, 2, 0, 0, 0, 0, 10000, process.pid};
        process.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        process.command = 0x51; // SERVICE_WIN32_OWN_PROCESS dispatch
        processes_[key] = std::move(process);
        return 0;
    }
    if (!(config.type & 0x30)) return 50;
    if (!refresh()) return 1722;
    if (records_[index].state == running) return demand ? 0 : 1056;
    if (config.start == 4) return 1058;
    // Only native listeners are eligible. No ImagePath or ServiceDll is executed.
    const auto& endpoint = endpoints[index];
    u64 generation = 0;
    int fd;
    auto result = client().bootstrap(endpoint.name, generation, fd);
    if (result == st::PENDING) {
        pollfd ready{fd, POLLIN, 0};
        int n = ::poll(&ready, 1, 11000);
        ::close(fd);
        if (!n) return 1053;
        if (n < 0) return 1722;
        result = client().bootstrap(endpoint.name, generation, fd);
    }
    if (result != st::SUCCESS || !refresh()) return 1722;
    auto& record = records_[index];
    if (!record.pid || (generation && generation != record.generation)) return terminated;
    return 0;
}
} // namespace nt
