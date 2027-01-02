#pragma once
#include "driver_host.hpp"
#include <deque>

namespace nt::server {
struct ConsoleDevice;
class ConDrvQueue;

class NativeConDrv final : public DriverHost {
public:
    NativeConDrv(Server& server, ConsoleDevice& device, ConDrvQueue& queue)
        : DriverHost(server), device_(device), queue_(queue) {}
    bool start(const char* image, u64 host) { return DriverHost::start(image, "--serve-condrv", host); }
    using DriverHost::take_peer;
    void cancel(u64 id) { cancellations_.push_back(id); }
    bool arm();

private:
    bool registered() override;
    bool send_one(int socket) override;
    bool receive(driver_io::Completion completion) override;
    void lost() override;
    void issued(u64 id);

    ConsoleDevice& device_;
    ConDrvQueue& queue_;
    const DeviceObject* target_ = nullptr;
    std::deque<u64> cancellations_;
};
} // namespace nt::server
