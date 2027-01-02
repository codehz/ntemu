#include "condrv_queue.hpp"
#include <cerrno>
#include <fcntl.h>
#include <new>
#include <sys/eventfd.h>
#include <utility>

namespace nt::server {
namespace {
constexpr size_t MaxRequests = 4096;
constexpr size_t MaxBytes = 64 * 1024 * 1024;

void signal_event(int fd) {
    // EAGAIN means the counter is already readable.
    while (::eventfd_write(fd, 1) < 0 && errno == EINTR) {}
}

bool nonblocking(int fd) {
    int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ((flags & O_NONBLOCK) || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
}
} // namespace

ConDrvQueue::~ConDrvQueue() {
    disconnect();
}

u64 ConDrvQueue::push(condrv::Descriptor d, std::vector<u8> input, std::vector<u8> output, int notify,
                      driver_io::Fd snapshot) {
    driver_io::Fd notification;
    notification.value = notify;
    // A sealed snapshot costs the same quota as resident input and output.
    size_t charge = snapshot.value >= 0 ? size_t(d.input_size) + d.output_size : input.capacity() + output.capacity();
    if (disconnected_ || !next_id_ || requests_.size() >= MaxRequests || charge > MaxBytes - bytes_ ||
        notify < -1 || (notify >= 0 && !nonblocking(notify))) return 0;

    d.id = next_id_;
    if (snapshot.value < 0) {
        d.input_size = input.size();
        d.output_size = output.size();
    }
    Requests::iterator it;
    try {
        it = requests_.try_emplace(d.id).first;
        auto& r = it->second;
        r.descriptor = d;
        r.input = std::move(input);
        r.output = std::move(output);
        r.notify = std::move(notification);
        r.bulk = std::move(snapshot);
        r.charge = charge;
    } catch (const std::bad_alloc&) {
        return 0;
    }
    ++next_id_;
    bytes_ += charge;
    if (next_ == requests_.end()) next_ = it;
    return d.id;
}

driver_io::Progress ConDrvQueue::send_head(int socket, const driver_io::Work& work) {
    auto& r = next_->second;
    auto progress = driver_io::send_work(socket, work, r.input, r.output, r.bulk.value);
    if (progress == driver_io::Progress::Done) {
        // Keep the logical charge through completion, not a second payload.
        r.bulk = {};
        std::vector<u8>().swap(r.input);
        std::vector<u8>().swap(r.output);
        r.state = State::Issued;
        ++next_;
    }
    return progress;
}

bool ConDrvQueue::complete_native(driver_io::Completion completion) {
    auto& result = completion.result;
    auto it = requests_.find(result.id);
    if (it == requests_.end()) return false;
    auto& r = it->second;
    if (r.state != State::Issued || result.output_size != r.descriptor.output_size) return false;
    r.output = std::move(completion.output.bytes);
    r.bulk = std::move(completion.output.fd);
    finish(r, result.status, result.information);
    return true;
}

void ConDrvQueue::finish(Request& r, NTSTATUS status, u64 information) {
    r.state = State::Completed;
    r.status = status;
    r.information = information;
    bytes_ -= r.charge;
    r.charge = r.bulk.value >= 0 ? r.descriptor.output_size : r.output.capacity();
    bytes_ += r.charge;
    if (r.notify.value >= 0) {
        signal_event(r.notify.value);
        r.notify = {};
    }
}

bool ConDrvQueue::take(u64 id, NTSTATUS& status, u64& info, driver_io::Payload& output) {
    auto it = requests_.find(id);
    if (it == requests_.end() || it->second.state != State::Completed) return false;
    auto& r = it->second;
    status = r.status;
    info = r.information;
    bytes_ -= r.charge;
    output.bytes = std::move(r.output);
    output.fd = std::move(r.bulk);
    requests_.erase(it);
    return true;
}

void ConDrvQueue::cancel(u64 id) {
    auto it = requests_.find(id);
    if (it == requests_.end()) return;
    if (it == next_) ++next_;
    bytes_ -= it->second.charge;
    requests_.erase(it);
}

void ConDrvQueue::disconnect() {
    if (disconnected_) return;
    disconnected_ = true;
    next_ = requests_.end();
    for (auto& [id, r] : requests_) {
        if (r.state == State::Completed) continue;
        // Discard unsent captures; only the driver can supply a result.
        r.bulk = {};
        std::vector<u8>().swap(r.input);
        std::vector<u8>().swap(r.output);
        finish(r, st::PIPE_DISCONNECTED, 0);
    }
}

} // namespace nt::server
