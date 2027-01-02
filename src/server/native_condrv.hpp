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
    NTSTATUS attach(u64 host) { return DriverHost::attach(u"\\Device\\ConDrv", host, target_); }
    using DriverHost::take_peer;
    void cancel(u64 id) { cancellations_.push_back(id); }
    bool arm();

private:
    bool send_one(int socket) override;
    bool receive(driver_io::Completion completion) override;
    void lost() override;
    void issued(u64 id);

    ConsoleDevice& device_;
    ConDrvQueue& queue_;
    u64 target_ = 0;
    std::deque<u64> cancellations_;
};
} // namespace nt::server
