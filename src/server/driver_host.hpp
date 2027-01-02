#pragma once
#include "wire/driver_io.hpp"
#include <map>
#include <set>
#include <string>
#include <string_view>

namespace nt::server {
struct Server;

// One dispatcher-owned child, with its own NT device namespace. Device
// references are borrowed from the sealed catalog and expire on stop/loss.
class DriverHost {
public:
    struct DeviceObject {
        u64 id;
        driver_io::Work work() const {
            driver_io::Work w{};
            w.device = id;
            return w;
        }
    };

    explicit DriverHost(Server& server) : server_(server) {}
    DriverHost(const DriverHost&) = delete;
    virtual ~DriverHost();
    bool active() const { return socket_ >= 0; }
    void stop();
    const DeviceObject* resolve(std::u16string_view name) const;
    void dispatch(int fd, u32 events);

protected:
    // fd 4 belongs to the manager unless handed to an adapter's peer.
    bool start(const char* image, const char* role = "--managed", u64 peer = 0, int image_fd = -1);
    bool start_service(int image_fd, std::u16string_view service);
    NTSTATUS entry_status = st::INVALID_IMAGE_FORMAT;
    int take_peer() { return std::exchange(peer_, -1); }
    bool arm(bool queued);
    bool ready() const { return sealed_; }
    virtual bool management(int) { return false; }

private:
    // Callbacks run on the dispatcher. False rejects the record/aborts the
    // channel. Send at most one record and re-arm for the remaining queue.
    virtual bool registered() = 0;
    virtual bool send_one(int socket) = 0;
    virtual bool receive(driver_io::Completion completion) = 0;
    virtual void lost() = 0;
    bool accept(driver_io::Completion completion);
    void fail();

    Server& server_;
    int socket_ = -1, peer_ = -1, watch_ = -1;
    bool sealed_ = false, queued_ = false, writable_ = false;
    std::map<std::u16string, DeviceObject> devices_;
    std::set<u64> ids_;
};
} // namespace nt::server
