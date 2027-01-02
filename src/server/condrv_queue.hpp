#pragma once
#include "abi/condrv.hpp"
#include "wire/driver_io.hpp"
#include <map>
#include <vector>

namespace nt::server {

// Runtime epoll thread: pending native driver work and unclaimed results.
class ConDrvQueue {
public:
    ConDrvQueue() = default;
    ~ConDrvQueue();
    ConDrvQueue(const ConDrvQueue&) = delete;
    ConDrvQueue& operator=(const ConDrvQueue&) = delete;

    // Takes ownership of notify even on failure. Pass -1 for no notification.
    u64 push(condrv::Descriptor d, std::vector<u8> input, std::vector<u8> output, int notify,
             driver_io::Fd snapshot = {});
    // Borrow the head until the entire seqpacket (including its fd) is sent.
    bool queued() const { return next_ != requests_.end(); }
    const condrv::Descriptor& head() const { return next_->second.descriptor; }
    driver_io::Progress send_head(int socket, const driver_io::Work& work);
    bool complete_native(driver_io::Completion completion);
    bool take(u64 id, NTSTATUS& status, u64& info, driver_io::Payload& output);
    void cancel(u64 id);
    void disconnect();

private:
    enum class State { Queued, Issued, Completed };
    struct Request {
        condrv::Descriptor descriptor;
        std::vector<u8> input, output;
        driver_io::Fd notify;
        State state = State::Queued;
        NTSTATUS status = st::PENDING;
        u64 information = 0;
        driver_io::Fd bulk;
        size_t charge = 0;
    };
    using Requests = std::map<u64, Request>;
    void finish(Request& r, NTSTATUS status, u64 information);

    // Monotonic IDs keep all unread requests in one FIFO suffix of the map.
    Requests requests_;
    Requests::iterator next_ = requests_.end();
    u64 next_id_ = 1;
    size_t bytes_ = 0;
    bool disconnected_ = false;
};

} // namespace nt::server
