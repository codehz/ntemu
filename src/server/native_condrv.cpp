#include "server_internal.hpp"
#include "native_condrv.hpp"
#include "condrv_queue.hpp"
#include "companion.hpp"
#include <spawn.h>
#include <utility>

namespace nt::server {
namespace {
struct Channel {
    int ends[2] = {-1, -1};
    ~Channel() { for (int fd : ends) if (fd >= 0) ::close(fd); }
    bool open() { return !::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends); }
};

int spawn_driver(pid_t& pid, const char* image, u64 host, int work, int commands) {
    auto exe = companion("ntemu-driver");
    auto id = std::to_string(host);
    char role[] = "--serve-condrv";
    char* args[] = {exe.data(), const_cast<char*>(image), role, id.data(), nullptr};
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) return error;
    // The work pair was opened first, so the second child endpoint is above 3.
    error = posix_spawn_file_actions_adddup2(&actions, work, 3);
    if (!error) error = posix_spawn_file_actions_adddup2(&actions, commands, 4);
    if (!error) error = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (!error) error = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
    if (!error) error = posix_spawn_file_actions_addclosefrom_np(&actions, 5);
    if (!error) error = ::posix_spawn(&pid, exe.c_str(), &actions, nullptr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}
} // namespace

bool NativeConDrv::start(ConsoleDevice& device, const char* image, u64 host) {
    Channel work, commands;
    if (!work.open() || !commands.open() || ::fcntl(work.ends[0], F_SETFL, O_NONBLOCK) ||
        !server_.watch_fd(work.ends[0])) return false;
    pid_t pid;
    int error = spawn_driver(pid, image, host, work.ends[1], commands.ends[1]);
    if (error) {
        errno = error;
        return false;
    }
    auto helper = std::make_unique<HostSupervisor>();
    helper->adopt(pid);
    helper->exit_watch = ::pidfd_open(pid, 0);
    if (!server_.watch_fd(helper->exit_watch)) {
        // Even on pidfd exhaustion, don't waitpid synchronously on the dispatcher.
        int saved = errno;
        helper->terminate();
        server_.unwatched_helpers.push_back(std::move(helper));
        errno = saved;
        return false;
    }
    watch_ = helper->exit_watch;
    child_ = pid;
    server_.consoles.emplace(watch_, std::move(helper));
    socket_ = std::exchange(work.ends[0], -1);
    peer_ = std::exchange(commands.ends[0], -1);
    server_.native_channels.emplace(socket_, &device);
    return true;
}

int NativeConDrv::take_peer() { return std::exchange(peer_, -1); }

void NativeConDrv::stop() {
    if (!active()) return;
    driver_io::send_work(socket_, {}, {}, {}, -1);
    server_.native_channels.erase(socket_);
    server_.close_fd(socket_);
    if (peer_ >= 0) ::close(take_peer());
    // EOF also stops the helper if the stop record could not be queued.
    auto it = server_.consoles.find(watch_);
    if (it != server_.consoles.end() && it->second->child == child_)
        it->second->deadline = Clock::now() + std::chrono::seconds(1);
}

bool NativeConDrv::arm(const ConDrvQueue& queue) {
    bool need = queue.queued() || !cancellations_.empty();
    if (need == writable_) return true;
    epoll_event event{};
    event.data.fd = socket_;
    event.events = need ? EPOLLIN | EPOLLOUT : EPOLLIN;
    if (::epoll_ctl(server_.epoll_fd, EPOLL_CTL_MOD, socket_, &event)) return false;
    writable_ = need;
    return true;
}

bool NativeConDrv::send(ConDrvQueue& queue, u64& issued) {
    using driver_io::Op;
    using driver_io::Progress;
    driver_io::Work work{};
    if (!cancellations_.empty()) {
        work.id = cancellations_.front();
        work.op = Op::Cancel;
        auto p = driver_io::send_work(socket_, work, {}, {}, -1);
        if (p != Progress::Done) return p == Progress::Retry;
        cancellations_.pop_front();
    } else if (queue.queued()) {
        const auto& d = queue.head();
        work.id = d.id;
        work.process = d.process;
        work.file = d.object;
        work.input_size = d.input_size;
        work.output_size = d.output_size;
        using enum condrv::Function;
        switch (d.function) {
        case Connect: work.op = Op::Create; work.tid = d.object; work.file = 0; break;
        case Create: work.op = Op::Create; work.file = d.process; break;
        case Disconnect: case Close: work.op = Op::Close; break;
        case Read: work.op = Op::Read; break;
        case Write: work.op = Op::Write; break;
        case User: work.op = Op::Control; work.code = condrv::IssueUserIo; break;
        }
        auto p = queue.send_head(socket_, work);
        if (p != Progress::Done) return p == Progress::Retry;
        issued = work.id;
    }
    return arm(queue);
}
} // namespace nt::server
