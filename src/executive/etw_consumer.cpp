#include "etw.hpp"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "kernel_client.hpp"
#include "nt_clock.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt::etw {
namespace {

struct Request {
    u32 logger, bytes;
    u64 buffer, bitmap, end_event, data_event, head, count, stats[2];
    u64 consumer, system_time, counter;

    bool writable() const {
        auto& vm = AddressSpace::get();
        return vm.writable(buffer, bytes) && vm.writable(bitmap, ((bytes / kPage + 31) / 32) * 4) &&
               vm.writable(head, 8) && vm.writable(count, 4) &&
               vm.writable(stats[0], 4) && vm.writable(stats[1], 4);
    }
};
static_assert(sizeof(Request) == 0x60 && offsetof(Request, consumer) == 0x48);

constexpr u32 header_size = 0x48;

struct Consumer final : Object {
    Request req{};
    std::shared_ptr<Object> end, data;
    int fd = -1;
    std::mutex mu;
    std::jthread worker;

    ~Consumer() override { stop(); }

    void stop() {
        std::lock_guard lock(mu);
        if (fd < 0) return;
        if (worker.joinable()) {
            worker.request_stop();
            ::shutdown(fd, SHUT_RDWR); // Wake poll even when the logger is idle.
            worker.join();
        }
        ::close(fd);
        fd = -1;
    }

    // Only this worker allocates. ProcessTrace clears bits as buffers retire.
    u64 reserve(u32 pages) const {
        auto bits = gp<u32>(req.bitmap);
        u32 run = 0;
        for (u32 i = 0; i < req.bytes / kPage; ++i) {
            auto word = std::atomic_ref(bits[i / 32]).load(std::memory_order_acquire);
            run = (word & (1u << (i % 32))) ? 0 : run + 1;
            if (run != pages) continue;
            u32 first = i + 1 - pages;
            for (u32 j = first; j <= i; ++j)
                std::atomic_ref(bits[j / 32]).fetch_or(1u << (j % 32));
            return req.buffer + first * kPage;
        }
        return 0;
    }

    void publish(const u8* record, u32 size) const {
        u32 used = align_up(header_size + size, 8);
        u32 capacity = align_up(used, kPage);
        u64 base = reserve(capacity / kPage);
        if (!base) return; // Real-time delivery cannot wait for the reader to free pages.
        std::memset(gp<void>(base), 0, header_size);
        *gp<u32>(base) = capacity;
        *gp<u32>(base + 0x30) = used;
        std::memcpy(gp<void>(base + header_size), record, size);
        std::memset(gp<void>(base + header_size + size), 0, used - header_size - size);

        // The reader exchanges head for sentinel 1 while draining. Only a
        // transition from NULL needs a wakeup, never a push onto that sentinel.
        std::atomic_ref(*gp<u32>(req.count)).fetch_add(1);
        std::atomic_ref head(*gp<u64>(req.head));
        u64 old = head.load();
        do {
            *gp<u64>(base + 0x20) = old;
        } while (!head.compare_exchange_weak(old, base + 0x20));
        if (!old) ntsync::event_set(data->sync_fd);
    }

    void receive(std::stop_token stop) const {
        u8 packet[32768 - header_size];
        pollfd pfd{fd, POLLIN, 0};
        while (!stop.stop_requested()) {
            auto n = ::recv(fd, packet, sizeof(packet), MSG_TRUNC);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN) break;
                if (::poll(&pfd, 1, -1) < 0 && errno != EINTR) break;
                continue;
            }
            if (!n || stop.stop_requested()) break;
            if (n < 0x50 || n > static_cast<ssize_t>(sizeof(packet))) continue;
            if (!req.writable()) break;
            publish(packet, n);
        }
        ::shutdown(fd, SHUT_RDWR);
        ntsync::event_set(end->sync_fd);
    }
};

NTSTATUS pin_event(u64 handle, std::shared_ptr<Object>& obj) {
    HandleEntry entry;
    if (!handles().entry(handle, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::Event) return st::OBJECT_TYPE_MISMATCH;
    if (!(entry.access & 2)) return st::ACCESS_DENIED;
    if (entry.obj->sync_fd < 0) return st::NOT_SUPPORTED;
    obj = std::move(entry.obj);
    return st::SUCCESS;
}

} // namespace

NTSTATUS consumer_control(Call& c) {
    auto& vm = AddressSpace::get();
    u64 ret = c.arg(5);
    if (ret && ((ret & 3) || !vm.writable(ret, 4))) return st::ACCESS_VIOLATION;
    if (c.arg32(0) == 0x0e) {
        if (c.arg32(2) != 8 || c.arg32(4)) return st::INFO_LENGTH_MISMATCH;
        if (!vm.readable(c.arg(1), 8)) return st::ACCESS_VIOLATION;
        u64 handle;
        std::memcpy(&handle, gp<void>(c.arg(1)), sizeof(handle));
        auto consumer = std::dynamic_pointer_cast<Consumer>(handles().get(handle));
        if (!consumer) return st::INVALID_HANDLE;
        consumer->stop(); // The caller still owns the handle until NtClose.
        if (ret) *gp<u32>(ret) = 0;
        return st::SUCCESS;
    }
    if (c.arg32(0) != 0x0b) return st::NOT_IMPLEMENTED;
    if (c.arg32(2) < sizeof(Request) || c.arg32(4) < sizeof(Request)) return st::BUFFER_TOO_SMALL;
    if (!vm.readable(c.arg(1), sizeof(Request)) || !vm.writable(c.arg(3), sizeof(Request)))
        return st::ACCESS_VIOLATION;
    Request req;
    std::memcpy(&req, gp<void>(c.arg(1)), sizeof(req));
    if (!req.bytes || ((req.bytes | req.buffer) & (kPage - 1)) || (req.head & 7) ||
        ((req.bitmap | req.count | req.stats[0] | req.stats[1]) & 3)) return st::INVALID_PARAMETER;
    if (!req.writable()) return st::ACCESS_VIOLATION;

    auto consumer = std::make_shared<Consumer>();
    consumer->req = req;
    auto status = pin_event(req.end_event, consumer->end);
    if (!ok(status)) return status;
    status = pin_event(req.data_event, consumer->data);
    if (!ok(status)) return status;

    proto::BufOut out;
    out.w32(static_cast<u32>(proto::TraceOp::Open));
    out.w32(req.logger);
    std::vector<u8> response;
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) < 0)
        return st::INSUFFICIENT_RESOURCES;
    consumer->fd = pair[0];
    status = client().trace(out, response, pair[1]);
    ::close(pair[1]);
    if (!ok(status)) return status;
    if (response.size() != sizeof(u32)) return st::UNSUCCESSFUL;
    req.system_time = system_time_100ns();
    req.counter = perf_counter_100ns();
    try {
        consumer->worker = std::jthread([self = consumer.get()](std::stop_token stop) { self->receive(stop); });
    } catch (const std::system_error&) {
        return st::INSUFFICIENT_RESOURCES;
    }
    req.consumer = handles().insert(consumer, 0, 0);
    std::memcpy(gp<void>(c.arg(3)), &req, sizeof(req));
    if (ret) *gp<u32>(ret) = sizeof(req);
    return st::SUCCESS;
}

} // namespace nt::etw
