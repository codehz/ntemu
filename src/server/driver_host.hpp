#pragma once
#include "wire/driver_io.hpp"
#include <map>
#include <set>
#include <string>
#include <string_view>

namespace nt::server {
struct Server;

// Dispatcher channel for a managed driver or one of its private adapter
// sessions. Only the main channel supervises the process and its catalog.
class DriverHost {
public:
    explicit DriverHost(Server& server) : server_(server) {}
    DriverHost(const DriverHost&) = delete;
    virtual ~DriverHost();
    bool active() const { return socket_ >= 0; }
    void stop();
    void dispatch(int fd, u32 events);

protected:
    bool start(const char* image, const char* role = "--managed", int image_fd = -1);
    NTSTATUS attach(std::u16string_view device, u64 pid, u64& local);
    bool start_service(int image_fd, std::u16string_view service);
    NTSTATUS entry_status = st::INVALID_IMAGE_FORMAT;
    int take_peer() { return std::exchange(peer_, -1); }
    bool arm(bool queued);
    bool ready() const { return sealed_; }
    virtual bool management(int) { return false; }

private:
    // Callbacks run on the dispatcher. False rejects the record/aborts the
    // channel. Send at most one record and re-arm for the remaining queue.
    virtual bool registered() { return true; }
    virtual bool send_one(int socket) = 0;
    virtual bool receive(driver_io::Completion completion) = 0;
    virtual void lost() = 0;
    bool accept(driver_io::Completion completion);
    void fail();

    Server& server_;
    int socket_ = -1, peer_ = -1, watch_ = -1;
    bool sealed_ = false, queued_ = false, writable_ = false;
    bool session_ = false;
    std::set<std::u16string> devices_;
    std::set<u64> ids_;
};
} // namespace nt::server
