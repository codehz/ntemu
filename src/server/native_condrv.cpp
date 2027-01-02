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
    condrv::NativeWork stop{};
    ::send(socket_, &stop, sizeof(stop), MSG_DONTWAIT | MSG_NOSIGNAL);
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
    condrv::NativeWork work{};
    int fd = -1;
    if (!cancellations_.empty()) work.descriptor.id = cancellations_.front();
    else if (!queue.queued()) return arm(queue);
    else if (!queue.prepare_native(work.descriptor, fd)) return false;

    iovec data{&work, sizeof(work)};
    msghdr msg{};
    msg.msg_iov = &data;
    msg.msg_iovlen = 1;
    alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(fd))]{};
    if (fd >= 0) {
        msg.msg_control = rights;
        msg.msg_controllen = sizeof(rights);
        auto* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(fd));
        std::memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    }
    auto n = ::sendmsg(socket_, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n < 0) return errno == EAGAIN || errno == EINTR;
    if (n != sizeof(work)) return false;
    if (!cancellations_.empty()) cancellations_.pop_front();
    else {
        issued = work.descriptor.id;
        queue.issue_head();
    }
    return arm(queue);
}

bool NativeConDrv::receive(condrv::NativeResult& result) {
    auto n = ::recv(socket_, &result, sizeof(result), MSG_DONTWAIT | MSG_TRUNC);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
        result.status = st::PENDING;
        return true;
    }
    return n == sizeof(result) && !result.reserved &&
           (result.id || result.status == st::SUCCESS || result.status == st::PIPE_DISCONNECTED);
}
} // namespace nt::server
