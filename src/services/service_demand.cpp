#include "service_demand.hpp"
#include "service_config.hpp"
#include "service_runtime.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "host.hpp"
#include <sys/socket.h>
#include <unistd.h>

namespace nt {
void ServiceDemands::Start::finish(u32 result) {
    for (int fd : replies) {
        if (result) ::send(fd, &result, sizeof(result), MSG_NOSIGNAL);
        ::close(fd);
    }
    replies.clear();
}

ServiceDemands::~ServiceDemands() {
    for (auto& [name, start] : starts_) start.finish(0);
    if (channel_ >= 0) ::close(channel_);
}

bool ServiceDemands::listen() {
    channel_ = client().service_channel(0);
    return channel_ >= 0;
}

bool ServiceDemands::monitor(ServiceRuntime& runtime, std::vector<pollfd>& waits) {
    using Clock = std::chrono::steady_clock;
    pollfd listen{channel_, POLLIN, 0};
    if (::poll(&listen, 1, 0) > 0) {
        proto::Op op;
        std::vector<u8> body;
        int reply;
        if (!proto::recv_message(channel_, op, body, reply)) return false;
        proto::BufIn in(body);
        const u32 slot = in.r32();
        std::u16string name;
        if (slot == UINT32_MAX) {
            RpcTriggers::Uuid id;
            for (auto& word : id) word = in.r32();
            if (in.ok) name = triggers_.lookup(id);
        } else if (slot && slot <= std::size(service_interfaces)) name = service_interfaces[slot - 1].name;
        if (op != proto::Op::ServiceDemand || !in.ok || in.at != in.n || reply < 0) {
            if (reply >= 0) ::close(reply);
            return false;
        }
        if (name.empty()) {
            ::close(reply);
        } else {
            auto& start = starts_[name];
            if (start.replies.size() >= 256)
                ::close(reply);
            else if (!start.replies.empty())
                start.replies.push_back(reply);
            else {
                auto status = runtime.status(name, 0);
                u32 error = runtime.check_delete(name);
                std::shared_ptr<ServiceRuntime::Activation> pending;
                if (!error && status[1] == 1) {
                    ServiceConfig config;
                    error = read_service(name, config);
                    if (!error) error = runtime.start(config, true, pending);
                    status = runtime.status(name, 0);
                }
                if (error) {
                    LOG_TRACE("[scm] demand %s failed: %u", narrow(name).c_str(), error);
                    ::close(reply);
                } else if (status[1] != 2 && status[1] != 4) {
                    ::close(reply);
                } else {
                    start.pid = status[7];
                    start.deadline = Clock::now() + std::chrono::seconds(10);
                    start.replies.push_back(reply);
                }
            }
        }
    }
    waits.push_back(listen);
    std::erase_if(starts_, [&](auto& entry) {
        auto& [name, start] = entry;
        if (start.replies.empty()) return true;
        auto status = runtime.status(name, 0);
        if ((start.pid && status[7] != start.pid) || Clock::now() >= start.deadline) start.finish(0);
        else if (status[1] == 2) start.pid = status[7];
        else start.finish(status[1] == 4 ? status[7] : 0);
        return start.replies.empty();
    });
    return true;
}
} // namespace nt
