#include "afd.hpp"
#include <poll.h>
#include <cerrno>
#include <chrono>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/eventfd.h>
#include "boot.hpp"

namespace nt {
namespace {
struct PollHeader { i64 timeout; u32 count, unique; };
struct PollEntry { u64 handle; u32 events; NTSTATUS status; };
static_assert(sizeof(PollHeader) == 16 && sizeof(PollEntry) == 16);
constexpr u32 receive = 1, expedited = 2, send_ready = 4, disconnect = 8, abort_event = 16,
              local_close = 32, connect_ready = 64, accept_ready = 128, connect_failed = 256;
}  // namespace

// AFD_POLL is buffered. Snapshot all entries before compacting results into
// the same guest buffer, and keep the file descriptions alive while sleeping.
NTSTATUS afd_poll(u64 in, u32 size, u64 out, u32 capacity, u64& info, std::unique_ptr<SocketMessage>& pending) {
    if (size < sizeof(PollHeader)) return st::INVALID_PARAMETER;
    auto header = *gp<PollHeader>(in);
    auto n = header.count;
    if (!n || n > (size - 16) / 16 || capacity < 16 + 16ull * n) return st::INVALID_PARAMETER;
    auto* entries = gp<PollEntry>(in + 16);
    std::vector<PollEntry> requests(entries, entries + n);
    std::vector<std::shared_ptr<File>> refs;
    std::vector<pollfd> fds;
    refs.reserve(n);
    fds.reserve(n);
    for (auto& e : requests) {
        NTSTATUS s;
        auto file = ref_as<File>(e.handle, ObjType::File, s);
        if (!file || file->dev != File::Dev::Afd || file->fd < 0) return st::INVALID_HANDLE;
        short mask = 0;
        // POLLIN denotes either queued connections or readable data, never
        // both. WSAAsyncSelect can subscribe to both before connecting.
        if (e.events & (receive | accept_ready)) {
            int listening = 0;
            socklen_t len = sizeof(listening);
            if (getsockopt(file->fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len)) return st::INVALID_HANDLE;
            e.events &= ~(listening ? receive : accept_ready);
            if (e.events & (receive | accept_ready)) mask |= POLLIN;
        }
        if (e.events & expedited) mask |= POLLPRI;
        if (e.events & (send_ready | connect_ready)) mask |= POLLOUT;
        if (e.events & disconnect) mask |= POLLRDHUP;
        fds.push_back({file->fd, mask, 0});
        refs.push_back(std::move(file));
    }
    auto collect = [header, out, requests = std::move(requests), refs = std::move(refs), fds = std::move(fds)]
                   (int epoll) mutable -> u32 {
        u32 n = fds.size();
        if (epoll >= 0) {
            std::map<int, u32> masks;
            for (auto& fd : fds) masks[fd.fd] |= fd.events;
            for (u32 i = 0; i < n; ++i) {
                if (!(requests[i].events & local_close)) continue;
                auto& file = *refs[i];
                std::lock_guard lk(file.mu);
                if (file.local_close_fd < 0) {
                    file.local_close_fd = eventfd(file.locally_closed, EFD_NONBLOCK | EFD_CLOEXEC);
                    if (file.local_close_fd < 0) return 0;
                }
                masks[file.local_close_fd] = EPOLLIN;
            }
            for (auto [fd, mask] : masks) {
                epoll_event ev{mask, {}};
                if (epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &ev)) return 0;
            }
            return 1;
        }
        int rc;
        do rc = ::poll(fds.data(), n, 0); while (rc < 0 && errno == EINTR);
        if (!rc && epoll == -1) return 0;
        header.count = 0;
        auto* result = gp<PollEntry>(out + 16);
        for (u32 i = 0; i < n; ++i) {
            auto re = fds[i].revents;
            if (requests[i].events & local_close) {
                std::lock_guard lk(refs[i]->mu);
                if (refs[i]->locally_closed) {
                    result[header.count++] = {requests[i].handle, local_close, st::SUCCESS};
                    continue;
                }
            }
            if (!re) continue;
            u32 events = 0;
            if (re & POLLIN) events |= receive | accept_ready;
            if (re & POLLPRI) events |= expedited;
            if (re & POLLOUT) events |= send_ready | connect_ready;
            if (re & (POLLHUP | POLLRDHUP)) events |= disconnect | receive;
            if (re & POLLERR) events = abort_event | connect_failed;
            events &= requests[i].events;
            if (events) result[header.count++] = {requests[i].handle, events, st::SUCCESS};
        }
        *gp<PollHeader>(out) = header;
        return 16 + 16 * header.count;
    };
    info = collect(header.timeout ? -1 : -2);
    if (info) return st::SUCCESS;

    // A single ring poll watches the entire set plus its deadline. Cancellation
    // therefore needs only one CQE, even when several descriptors wake together.
    auto op = std::make_unique<SocketMessage>();
    op->poll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (op->poll_fd < 0 || !collect(op->poll_fd)) return st::INSUFFICIENT_RESOURCES;
    if (header.timeout != INT64_MAX && header.timeout != INT64_MIN) {
        auto ticks = header.timeout < 0 ? -header.timeout : std::max<i64>(1, header.timeout - system_time_100ns());
        itimerspec spec{};
        spec.it_value = {ticks / 10000000, ticks % 10000000 * 100};
        op->timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
        epoll_event ev{EPOLLIN, {}};
        if (op->timer_fd < 0 || timerfd_settime(op->timer_fd, 0, &spec, nullptr) ||
            epoll_ctl(op->poll_fd, EPOLL_CTL_ADD, op->timer_fd, &ev)) return st::INSUFFICIENT_RESOURCES;
    }
    op->collect = [collect = std::move(collect)]() mutable { return collect(-2); };
    pending = std::move(op);
    return st::PENDING;
}
}  // namespace nt
