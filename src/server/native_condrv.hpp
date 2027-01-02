#pragma once
#include "wire/driver_io.hpp"
#include <deque>

namespace nt::server {
struct Server;
struct ConsoleDevice;
class ConDrvQueue;

// A is owned by the dispatcher. B is handed off exactly once, to conhost.
class NativeConDrv {
public:
    explicit NativeConDrv(Server& server) : server_(server) {}
    NativeConDrv(const NativeConDrv&) = delete;
    ~NativeConDrv() { stop(); }
    bool start(ConsoleDevice& device, const char* image, u64 host);
    void stop();
    bool active() const { return socket_ >= 0; }
    int take_peer();
    int channel() const { return socket_; }
    void cancel(u64 id) { cancellations_.push_back(id); }
    bool arm(const ConDrvQueue& queue);
    bool send(ConDrvQueue& queue, u64& issued);

private:
    Server& server_;
    int socket_ = -1, peer_ = -1, watch_ = -1;
    int child_ = 0;
    bool writable_ = false;
    std::deque<u64> cancellations_;
};
} // namespace nt::server
