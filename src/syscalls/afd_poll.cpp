#include "afd.hpp"
#include <poll.h>
#include <cerrno>
#include <chrono>
#include "boot.hpp"

namespace nt {
namespace {
struct PollHeader { i64 timeout; u32 count, unique; };
struct PollEntry { u64 handle; u32 events; NTSTATUS status; };
static_assert(sizeof(PollHeader) == 16 && sizeof(PollEntry) == 16);
constexpr u32 receive = 1, expedited = 2, send_ready = 4, disconnect = 8, abort_event = 16,
              connect_ready = 64, accept_ready = 128, connect_failed = 256;
}  // namespace

// AFD_POLL is buffered. Snapshot all entries before compacting results into
// the same guest buffer, and keep the file descriptions alive while sleeping.
NTSTATUS afd_poll(u64 in, u32 size, u64 out, u32 capacity, u64& info) {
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
        if (e.events & (receive | accept_ready)) mask |= POLLIN;
        if (e.events & expedited) mask |= POLLPRI;
        if (e.events & (send_ready | connect_ready)) mask |= POLLOUT;
        if (e.events & disconnect) mask |= POLLRDHUP;
        fds.push_back({file->fd, mask, 0});
        refs.push_back(std::move(file));
    }
    using namespace std::chrono;
    bool forever = header.timeout == INT64_MAX || header.timeout == INT64_MIN;
    auto ticks = header.timeout < 0 ? -(__int128)header.timeout : (__int128)header.timeout - system_time_100ns();
    auto now = steady_clock::now();
    auto max_ns = (steady_clock::time_point::max() - now).count();
    auto deadline = now + nanoseconds(ticks <= 0 ? 0 : ticks > max_ns / 100 ? max_ns : (i64)ticks * 100);
    for (;;) {
        auto ns = std::max<i64>(0, (deadline - steady_clock::now()).count());
        timespec ts{ns / 1000000000, ns % 1000000000};
        if (::ppoll(fds.data(), n, forever ? nullptr : &ts, nullptr) >= 0) break;
        if (errno != EINTR) return st::UNSUCCESSFUL;
    }
    header.count = 0;
    auto* result = gp<PollEntry>(out + 16);
    for (u32 i = 0; i < n; ++i) {
        auto re = fds[i].revents;
        if (!re) continue;
        u32 events = 0;
        if (re & POLLIN) events |= receive | accept_ready;
        if (re & POLLPRI) events |= expedited;
        if (re & POLLOUT) events |= send_ready | connect_ready;
        if (re & (POLLHUP | POLLRDHUP)) events |= disconnect | receive;
        if (re & POLLERR) events |= abort_event | connect_failed;
        events &= requests[i].events;
        if (events) result[header.count++] = {requests[i].handle, events, st::SUCCESS};
    }
    *gp<PollHeader>(out) = header;
    info = 16 + 16ull * header.count;
    return st::SUCCESS;
}
}  // namespace nt
