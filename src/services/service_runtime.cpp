#include "service_runtime.hpp"
#include "kernel_client.hpp"
#include "service_config.hpp"
#include <algorithm>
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

bool system32_file(const std::u16string& path, std::u16string_view suffix) {
    auto upper = upcase(path);
    std::u16string_view tail = upper;
    constexpr std::u16string_view prefixes[] = {u"%SYSTEMROOT%\\SYSTEM32\\", u"C:\\WINDOWS\\SYSTEM32\\"};
    for (auto prefix : prefixes) {
        if (!tail.starts_with(prefix)) continue;
        tail.remove_prefix(prefix.size());
        return tail.ends_with(suffix) && tail.find_first_of(u"\\/\"") == tail.npos &&
               (suffix != u".DLL" ? tail == suffix : tail.size() > 4);
    }
    return false;
}

// Split an ImagePath on whitespace, honouring double quotes.
bool tokenize_image(const std::u16string& image, std::vector<std::u16string>& out) {
    out.clear();
    std::u16string current;
    bool in_quotes = false, have = false;
    for (char16_t c : image) {
        if (c == u'"') { in_quotes = !in_quotes; have = true; }
        else if (!in_quotes && (c == u' ' || c == u'\t')) {
            if (have) { out.push_back(std::move(current)); current.clear(); have = false; }
        } else if (c < 32) return false;
        else { current.push_back(c); have = true; }
    }
    if (in_quotes) return false;
    if (have) out.push_back(std::move(current));
    return !out.empty();
}

bool single_argument(const std::u16string& value) {
    return !value.empty() && value.front() != u'-' && value.find_first_of(u"\\/\" \t") == value.npos &&
           std::none_of(value.begin(), value.end(), [](char16_t c) { return c < 32; });
}

bool builtin_account(const std::u16string& account, u32& rid) {
    auto name = upcase(account);
    constexpr std::u16string_view authority = u"NT AUTHORITY\\";
    if (name.starts_with(authority)) name = name.substr(authority.size());
    if (account.empty() || name == u"LOCALSYSTEM" || name == u"SYSTEM") rid = 18;
    else if (name == u"LOCALSERVICE") rid = 19;
    else if (name == u"NETWORKSERVICE") rid = 20;
    else return false;
    return true;
}

// Rebuild the command instead of forwarding registry arguments. Keep the
// image's -p option and select exactly one service from its -k group.
u32 svchost_args(const ServiceConfig& config, const std::vector<std::u16string>& tokens, std::u16string& args) {
    if (!system32_file(tokens.front(), u"SVCHOST.EXE") || !system32_file(config.dll, u".DLL")) return 50;
    if (!single_argument(config.name)) return 87;
    bool policy = false, selected = false;
    std::u16string group;
    for (size_t i = 1; i < tokens.size(); ++i) {
        auto flag = upcase(tokens[i]);
        if (flag == u"-P" && !policy) policy = true;
        else if (flag == u"-K" && group.empty() && i + 1 < tokens.size()) {
            group = tokens[++i];
            if (!single_argument(group)) return 87;
        } else if (flag == u"-S" && !selected && i + 1 < tokens.size()) {
            if (upcase(tokens[++i]) != upcase(config.name)) return 87;
            selected = true;
        } else return 87;
    }
    if (group.empty()) return 87;
    if (!svchost_member(group, config.name)) return 1083;
    args = u"-k " + group + (policy ? u" -p -s " : u" -s ") + config.name;
    return 0;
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

bool ServiceRuntime::Instance::publish() {
    if (!notification) return true;
    // WaitServiceState consumes SERVICE_NOTIFY_* bits, not SERVICE_* values.
    u32 mask = deleting ? 0x200 : 1u << (status[1] - 1);
    if (mask == published) return true;
    if (!ok(client().publish_service_state(notification, mask))) return false;
    published = mask;
    return true;
}

u32 ServiceRuntime::state_name(const std::u16string& name, u64& result) {
    auto& instance = instances_.at(upcase(name));
    if (!instance.notification) instance.notification = (u64(proto::kServiceStateTag) << 32) | u32(client().allocate_luid());
    if (!instance.publish()) {
        if (!instance.published) instance.notification = 0;
        return 1722;
    }
    result = instance.notification;
    return 0;
}

void ServiceRuntime::retain(const std::u16string& name) {
    ++instances_[upcase(name)].handles;
}

void ServiceRuntime::release(const std::u16string& name) {
    auto key = upcase(name);
    auto& instance = instances_.at(key);
    if (--instance.handles) return;
    if (instance.deleting) finish_delete(key);
    else if (instance.name.empty() && !instance.generation && !instance.activation && !instance.notification)
        instances_.erase(key);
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
    if (!instance.publish()) {
        instance.deleting = false;
        return 1722;
    }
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

bool ServiceRuntime::monitor(std::vector<pollfd>& waits, bool& busy) {
    bool completed = false;
    for (auto it = instances_.begin(); it != instances_.end();) {
        auto& [key, process] = *it++;
        if (process.exit_fd < 0) {
            if (process.activation) {
                if (process.activation->dependencies.empty()) advance(process, waits);
                else advance_dependencies(process);
                if (!process.activation) completed = true;
            }
            if (!process.publish()) return false;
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
            if (!process.publish()) return false;
            waits.push_back(exit);
            continue;
        }
        ::close(process.exit_fd);
        process.exit_fd = -1;
        if (process.status[1] != stopped)
            process.status = {0x10, stopped, 0, process.status[3] ? process.status[3] : terminated};
        if (!process.publish()) return false;
        if (process.deleting) finish_delete(key);
    }
    busy |= completed;
    return true;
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

void ServiceRuntime::advance_dependencies(Instance& instance) {
    auto act = instance.activation; // launch_pe replaces the instance on success.
    u32 error = instance.deleting ? 1072 : drain_ ? 1053 : 0;
    if (std::chrono::steady_clock::now() >= act->deadline) error = 1053;
    for (auto& dep : act->dependencies) {
        if (error) break;
        auto current = status(dep.name, 0);
        if ((dep.pending && dep.pending->error.value_or(0)) || (dep.pid && dep.pid != current[7]) ||
            (current[1] != 2 && current[1] != running)) {
            error = 1068;
            break;
        }
        dep.pid = current[7];
        if (current[1] != running) return;
    }
    if (!error) error = launch_pe(instance, act->target, act->target_image, act->target_args, act->target_account);
    act->error = error;
    if (error) {
        instance.status = {act->target.type, stopped, 0, error};
        instance.activation.reset();
    }
}

u32 ServiceRuntime::prepare_pe(const ServiceConfig& config, std::u16string& image, std::u16string& args, u32& account) {
    if (!builtin_account(config.account, account)) return 50;
    image = config.image;
    args.clear();
    if (key_iso(config)) { image = u"C:\\Windows\\System32\\ntservice.exe"; return 0; }
    std::vector<std::u16string> tokens;
    if (!tokenize_image(config.image, tokens)) return 87;
    if (upcase(tokens.front()).ends_with(u"\\SVCHOST.EXE")) {
        if (auto e = svchost_args(config, tokens, args)) return e;
        image = u"C:\\Windows\\System32\\svchost.exe";
    } else if (!config.dll.empty()) return 50;
    for (const auto& entry : service_interfaces) {
        if (!entry.sid.empty() && upcase(config.name) == entry.name &&
            (config.sid_type != 1 || account != entry.account || args.empty())) return 5;
    }
    return 0;
}

u32 ServiceRuntime::launch_pe(Instance& instance, const ServiceConfig& config, const std::u16string& image,
                             const std::u16string& args, u32 account) {
    Instance process;
    process.handles = instance.handles;
    process.notification = instance.notification;
    process.published = instance.published;
    process.name = config.name;
    process.split_host = !args.empty(); // validated svchost -s, irrespective of configured Type
    auto s = client().launch_service(config.name, image, args, account, config.sid_type, process.pid, process.exit_fd);
    if (!ok(s)) return s == st::OBJECT_NAME_NOT_FOUND ? 2 : 1053;
    process.status = {config.type, 2, 0, 0, 0, 0, 10000, process.pid};
    process.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    process.command = config.type == 0x10 ? 0x51 : 0x50;
    instance = std::move(process);
    return 0;
}

u32 ServiceRuntime::start_dependencies(const ServiceConfig& config, std::vector<Activation::Dependency>& deps) {
    std::u16string_view rest = config.dependencies;
    while (!rest.empty()) {
        auto part = rest.substr(0, rest.find(u'\0'));
        rest.remove_prefix(std::min(rest.size(), part.size() + 1));
        ServiceConfig dep;
        if (part.empty() || part.front() == u'+' || read_service(part, dep) || dep.start == 4) return 1068;
        auto key = upcase(dep.name);
        if (dep.type == 1 && (key == u"NSIPROXY" || key == u"AFD")) continue;
        // Until RpcSs is image-hosted its local mapper is the available dependency.
        if (key == u"RPCSS") {
            dep = {};
            if (read_service(u"RpcEptMapper", dep) || dep.start == 4) return 1068;
        }
        if (check_delete(dep.name)) return 1068;
        std::shared_ptr<Activation> pending;
        if (auto e = start(dep, true, pending)) return e == 1059 ? e : 1068;
        auto current = status(dep.name, dep.type);
        if (current[1] != running && current[1] != 2) return 1068;
        deps.push_back({std::move(dep.name), current[7], std::move(pending)});
    }
    return 0;
}

u32 ServiceRuntime::start(const ServiceConfig& config, bool demand, std::shared_ptr<Activation>& pending) {
    auto index = service_index(config.name);
    auto key = upcase(config.name);
    if (index == std::size(endpoints)) {
        if (config.start == 4) return 1058;
        if (config.type != 0x10 && config.type != 0x20) return 50;
        auto& instance = instances_[key];
        if (instance.planning || depth_ >= 64) return 1059;
        if (instance.exit_fd >= 0) return demand ? 0 : 1056;
        if (instance.activation) {
            if (!demand) return 1056;
            pending = instance.activation;
            return 0;
        }
        std::u16string image, args;
        u32 account = 0;
        if (auto e = prepare_pe(config, image, args, account)) return e;
        std::vector<Activation::Dependency> deps;
        if (!key_iso(config) && !config.dependencies.empty()) {
            instance.planning = true;
            ++depth_;
            auto error = start_dependencies(config, deps);
            --depth_;
            instance.planning = false;
            if (error) return error;
        }
        if (deps.empty()) return launch_pe(instance, config, image, args, account);
        pending = std::make_shared<Activation>();
        pending->target = config;
        pending->target_image = std::move(image);
        pending->target_args = std::move(args);
        pending->target_account = account;
        pending->dependencies = std::move(deps);
        pending->deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        instance.activation = pending;
        instance.status = {config.type, 2, 0, 0, 0, 0, 11000, 0};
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
