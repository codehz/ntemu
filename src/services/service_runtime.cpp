#include "service_runtime.hpp"
#include "kernel_client.hpp"
#include "service_config.hpp"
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
// The Win11 LSA service uses a private three-argument DLL entry. Only
// substitute the managed host for the image's exact service contract.
bool key_iso(const ServiceConfig& config) {
    return config.type == 0x20 && upcase(config.name) == u"KEYISO" &&
           upcase(config.account) == u"LOCALSYSTEM" && upcase(config.dependencies) == u"RPCSS" &&
           upcase(config.image) == u"%SYSTEMROOT%\\SYSTEM32\\LSASS.EXE" &&
           upcase(config.dll) == u"%SYSTEMROOT%\\SYSTEM32\\KEYISO.DLL";
}
} // namespace

ServiceRuntime& service_runtime() {
    static ServiceRuntime runtime;
    return runtime;
}

ServiceRuntime::~ServiceRuntime() {
    if (watch_ >= 0) ::close(watch_);
}

ServiceRuntime::Activation::~Activation() {
    if (fd >= 0) ::close(fd);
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
    if (!ok(client().watch_endpoints(snapshot, drain_, watch_))) return false;
    for (size_t i = 0; i < snapshot.size(); ++i) {
        if (endpoints[i].service_name.empty()) continue;
        std::u16string key(endpoints[i].service_name);
        auto& instance = instances_[key];
        auto [pid, generation] = snapshot[i];
        if (generation != instance.generation || pid) {
            instance.generation = generation;
            if (pid || !instance.activation)
                instance.status = {0, pid ? running : stopped, 0, 0, 0, 0, 0, pid};
        } else if (instance.status[7]) {
            instance.status = {0, stopped, 0, terminated};
        }
    }
    return true;
}

ServiceStatus ServiceRuntime::status(const std::u16string& name, u32 type) const {
    auto it = instances_.find(upcase(name));
    auto result = it == instances_.end() ? ServiceStatus{type, stopped} : it->second.status;
    if (!result[0]) result[0] = type;
    return result;
}

void ServiceRuntime::retain(const std::u16string& name) {
    ++instances_[upcase(name)].handles;
}

void ServiceRuntime::release(const std::u16string& name) {
    auto key = upcase(name);
    auto& instance = instances_.at(key);
    if (--instance.handles) return;
    if (instance.deleting) finish_delete(key);
    else if (instance.name.empty() && !instance.generation && !instance.activation) instances_.erase(key);
}

void ServiceRuntime::finish_delete(const std::u16string& key) {
    auto it = instances_.find(key);
    if (it == instances_.end()) return;
    auto& instance = it->second;
    if (!instance.deleting || instance.handles || instance.activation || instance.status[1] != stopped ||
        instance.exit_fd >= 0) return;
    auto error = remove_service(key);
    if (!error || error == 1060) instances_.erase(it);
}

u32 ServiceRuntime::check_delete(const std::u16string& name) {
    auto key = upcase(name);
    finish_delete(key);
    auto it = instances_.find(key);
    return it != instances_.end() && it->second.deleting ? 1072 : 0;
}

u32 ServiceRuntime::mark_delete(const std::u16string& name) {
    auto& instance = instances_.at(upcase(name));
    if (instance.deleting) return 1072;
    instance.deleting = true;
    return 0;
}

ServiceRuntime::Instance* ServiceRuntime::find_process(u64 pid) {
    for (auto& [key, process] : instances_)
        if (process.exit_fd >= 0 && process.pid == pid) return &process;
    return nullptr;
}

bool ServiceRuntime::Instance::request_stop() {
    if (status[1] != running || !(status[2] & 1) || command || stop_requested) return false;
    command = 1;
    stop_requested = true;
    return true;
}

bool ServiceRuntime::monitor(std::vector<pollfd>& waits) {
    bool completed = false;
    for (auto it = instances_.begin(); it != instances_.end();) {
        auto& [key, process] = *it++;
        if (process.exit_fd < 0) {
            if (process.activation) {
                advance(process, waits);
                completed |= !process.activation;
            }
            if (process.deleting) finish_delete(key);
            continue;
        }
        pollfd exit{process.exit_fd, POLLIN, 0};
        if (::poll(&exit, 1, 0) <= 0) {
            if (drain_ && process.request_stop()) completed = true;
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
        if (process.deleting) finish_delete(key);
    }
    return completed;
}

// Each activation has one broker wait. RPC waiters retain its result even
// if another generation starts before their replies are sent.
void ServiceRuntime::advance(Instance& instance, std::vector<pollfd>& waits) {
    auto& start = *instance.activation;
    pollfd ready{start.fd, POLLIN, 0};
    if (std::chrono::steady_clock::now() >= start.deadline) start.error = 1053;
    else if (::poll(&ready, 1, 0) > 0) {
        ::close(start.fd);
        start.fd = -1;
        auto s = client().bootstrap(endpoints[start.endpoint].name, start.generation, start.fd);
        if (s == st::SUCCESS) {
            if (!refresh()) start.error = 1722;
            else if (!instance.status[7] || (start.generation && instance.generation != start.generation))
                start.error = terminated;
            else start.error = 0;
        } else if (s != st::PENDING) start.error = 1722;
    }
    if (!start.error) {
        waits.push_back({start.fd, POLLIN, 0});
        return;
    }
    if (instance.status[1] == 2) instance.status = {0, stopped, 0, *start.error};
    instance.activation.reset();
}

u32 ServiceRuntime::start(const ServiceConfig& config, bool demand, std::shared_ptr<Activation>& pending) {
    auto index = service_index(config.name);
    auto key = upcase(config.name);
    if (index == std::size(endpoints)) {
        if (config.start == 4) return 1058;
        if ((config.type != 0x10 && config.type != 0x20) ||
            (!config.account.empty() && upcase(config.account) != u"LOCALSYSTEM")) return 50;
        auto& instance = instances_.at(key);
        if (instance.exit_fd >= 0) return 1056;
        const bool hosted = key_iso(config);
        if (!hosted && !config.dll.empty()) return 50;
        if (!hosted && !config.dependencies.empty()) return 1068;
        Instance process;
        process.handles = instance.handles;
        process.name = config.name;
        static const std::u16string host_image = u"C:\\Windows\\System32\\ntservice.exe";
        auto s = client().launch_service(hosted ? host_image : config.image, process.pid, process.exit_fd);
        if (!ok(s)) return s == st::OBJECT_NAME_NOT_FOUND ? 2 : 1053;
        process.status = {config.type, 2, 0, 0, 0, 0, 10000, process.pid};
        process.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        process.command = config.type == 0x10 ? 0x51 : 0x50;
        instance = std::move(process);
        return 0;
    }
    if (!(config.type & 0x30)) return 50;
    if (!refresh()) return 1722;
    auto& instance = instances_[key];
    if (instance.status[1] == running) return demand ? 0 : 1056;
    if (instance.activation) {
        if (!demand) return 1056;
        pending = instance.activation;
        return 0;
    }
    if (config.start == 4) return 1058;
    // Only native listeners are eligible. No ImagePath or ServiceDll is executed.
    const auto& endpoint = endpoints[index];
    u64 generation = 0;
    int fd;
    auto result = client().bootstrap(endpoint.name, generation, fd);
    if (result == st::PENDING) {
        pending = instance.activation = std::make_shared<Activation>();
        pending->endpoint = index;
        pending->generation = generation;
        pending->fd = fd;
        pending->deadline = std::chrono::steady_clock::now() + std::chrono::seconds(11);
        instance.status = {0, 2, 0, 0, 0, 0, 11000};
        return 0;
    }
    if (result != st::SUCCESS || !refresh()) return 1722;
    auto& record = instances_[key];
    if (!record.status[7] || (generation && generation != record.generation)) return terminated;
    return 0;
}
} // namespace nt
