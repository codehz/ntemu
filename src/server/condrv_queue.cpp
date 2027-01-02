#include "condrv_queue.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <unistd.h>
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

bool copy_output(std::vector<u8>& output, u32 offset, std::span<const u8> src) {
    if (offset > output.size() || src.size() > output.size() - offset) return false;
    if (!src.empty()) std::memcpy(output.data() + offset, src.data(), src.size());
    return true;
}
} // namespace

ConDrvQueue::ConDrvQueue() : ready_(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) {}

ConDrvQueue::~ConDrvQueue() {
    disconnect();
    if (ready_ >= 0) ::close(ready_);
}

u64 ConDrvQueue::push(condrv::Descriptor d, std::vector<u8> input, std::vector<u8> output, int notify,
                      driver_io::Fd snapshot) {
    auto fail = [notify]() -> u64 {
        if (notify >= 0) ::close(notify);
        return 0;
    };
    // A sealed snapshot costs the same quota as resident input and output.
    size_t charge = snapshot.value >= 0 ? size_t(d.input_size) + d.output_size : input.capacity() + output.capacity();
    if (disconnected_ || ready_ < 0 || !next_id_ || requests_.size() >= MaxRequests ||
        charge > MaxBytes - bytes_ ||
        notify < -1 || (notify >= 0 && !nonblocking(notify))) return fail();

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
        r.notify = notify;
        r.bulk = std::move(snapshot);
        r.charge = charge;
    } catch (const std::bad_alloc&) {
        return fail();
    }
    ++next_id_;
    bytes_ += charge;
    if (next_ == requests_.end()) {
        next_ = it;
        signal_event(ready_);
    }
    return d.id;
}

void ConDrvQueue::advance() {
    if (++next_ == requests_.end()) {
        eventfd_t value;
        while (::eventfd_read(ready_, &value) < 0 && errno == EINTR) {}
    }
}

NTSTATUS ConDrvQueue::read(std::span<u8> dst, u64& info) {
    info = 0;
    if (disconnected_) return st::PIPE_DISCONNECTED;
    if (next_ == requests_.end()) return st::PENDING;
    auto& r = next_->second;
    if (dst.size() < sizeof(r.descriptor)) return st::BUFFER_TOO_SMALL;
    std::memcpy(dst.data(), &r.descriptor, sizeof(r.descriptor));
    dst = dst.subspan(sizeof(r.descriptor));
    size_t prefix = std::min(dst.size(), r.input.size());
    if (prefix) std::memcpy(dst.data(), r.input.data(), prefix);
    info = sizeof(r.descriptor) + prefix;
    issue_head();
    return st::SUCCESS;
}

driver_io::Progress ConDrvQueue::send_head(int socket, const driver_io::Work& work) {
    auto& r = next_->second;
    auto progress = driver_io::send_work(socket, work, r.input, r.output, r.bulk.value);
    if (progress == driver_io::Progress::Done) {
        // Keep the logical charge through completion, not a second payload.
        r.bulk = {};
        std::vector<u8>().swap(r.input);
        std::vector<u8>().swap(r.output);
        issue_head();
    }
    return progress;
}

void ConDrvQueue::issue_head() {
    next_->second.state = State::Issued;
    advance();
}

bool ConDrvQueue::complete_native(driver_io::Completion completion) {
    auto& result = completion.result;
    auto* r = issued(result.id);
    if (!r || result.output_size != r->descriptor.output_size) return false;
    r->output = std::move(completion.output.bytes);
    r->bulk = std::move(completion.output.fd);
    finish(*r, result.status, result.information);
    return true;
}

ConDrvQueue::Request* ConDrvQueue::issued(u64 id) {
    auto it = requests_.find(id);
    if (it == requests_.end() || it->second.state != State::Issued) return nullptr;
    return &it->second;
}

NTSTATUS ConDrvQueue::input(u64 id, u32 offset, std::span<u8> dst, u64& info) {
    info = 0;
    auto* r = issued(id);
    if (!r || offset > r->input.size()) return st::INVALID_PARAMETER;
    info = std::min(dst.size(), r->input.size() - offset);
    if (info) std::memcpy(dst.data(), r->input.data() + offset, info);
    return st::SUCCESS;
}

NTSTATUS ConDrvQueue::output(u64 id, u32 offset, std::span<const u8> src, u64& info) {
    info = 0;
    auto* r = issued(id);
    if (!r || !copy_output(r->output, offset, src)) return st::INVALID_PARAMETER;
    info = src.size();
    return st::SUCCESS;
}

void ConDrvQueue::finish(Request& r, NTSTATUS status, u64 information) {
    r.state = State::Completed;
    r.status = status;
    r.information = information;
    bytes_ -= r.charge;
    r.charge = r.bulk.value >= 0 ? r.descriptor.output_size : r.output.capacity();
    bytes_ += r.charge;
    std::vector<u8>().swap(r.input);
    if (r.notify >= 0) {
        signal_event(r.notify);
        ::close(r.notify);
        r.notify = -1;
    }
}

NTSTATUS ConDrvQueue::complete(const condrv::Complete& c, std::span<const u8> write) {
    auto* r = issued(c.id);
    if (!r || c.write.size != write.size() || !copy_output(r->output, c.write.offset, write))
        return st::INVALID_PARAMETER;
    finish(*r, c.status, c.information);
    return st::SUCCESS;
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
    if (it == next_) advance();
    auto& r = it->second;
    bytes_ -= r.charge;
    if (r.notify >= 0) ::close(r.notify);
    requests_.erase(it);
}

void ConDrvQueue::disconnect() {
    if (disconnected_) return;
    disconnected_ = true;
    next_ = requests_.end();
    for (auto& [id, r] : requests_) {
        if (r.state == State::Completed) continue;
        r.bulk = {}; // Never return the input snapshot as an output on failure.
        finish(r, st::PIPE_DISCONNECTED, 0);
    }
    if (ready_ >= 0) signal_event(ready_);
}

} // namespace nt::server
