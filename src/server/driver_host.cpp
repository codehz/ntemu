#include "server_internal.hpp"
#include "driver_host.hpp"
#include "companion.hpp"
#include <spawn.h>

namespace nt::server {
namespace {
struct Channel {
    int ends[2] = {-1, -1};
    ~Channel() { for (int fd : ends) if (fd >= 0) ::close(fd); }
    bool open() { return !::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends); }
};

int spawn_driver(pid_t& pid, const char* image, const char* role, int work, int commands, int image_fd) {
    auto exe = companion("ntemu-driver");
    char* args[] = {exe.data(), const_cast<char*>(image), const_cast<char*>(role), nullptr};
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) return error;
    // The work pair was opened first, so the second child endpoint is above 3.
    error = posix_spawn_file_actions_adddup2(&actions, work, 3);
    if (!error) error = posix_spawn_file_actions_adddup2(&actions, commands, 4);
    if (!error) error = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (!error) error = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
    if (!error && image_fd >= 0) error = posix_spawn_file_actions_adddup2(&actions, image_fd, 5);
    if (!error) error = posix_spawn_file_actions_addclosefrom_np(&actions, image_fd >= 0 ? 6 : 5);
    if (!error) error = ::posix_spawn(&pid, exe.c_str(), &actions, nullptr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

} // namespace

DriverHost::~DriverHost() { stop(); }

bool DriverHost::start_service(int image_fd, std::u16string_view service) {
    // The trusted snapshot, not a path resolved from guest data, becomes
    // fd 5. Send the UTF-16 service name before the first management call.
    if (!start("/proc/self/fd/5", "--service", image_fd)) return false;
    ssize_t n;
    auto bytes = service.size() * sizeof(char16_t);
    do n = ::send(peer_, service.data(), bytes, MSG_DONTWAIT | MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
    if (n == ssize_t(bytes)) return true;
    stop();
    return false;
}

NTSTATUS DriverHost::attach(std::u16string_view device, u64 pid, u64& local) {
    Channel work, peer;
    if (!work.open() || !peer.open() || ::fcntl(work.ends[0], F_SETFL, O_NONBLOCK) ||
        !server_.watch_fd(work.ends[0])) return st::INSUFFICIENT_RESOURCES;
    auto status = server_.attach_driver(device, pid, work.ends[0], peer.ends[1], work.ends[1], local);
    if (!ok(status)) return status;
    socket_ = std::exchange(work.ends[0], -1);
    peer_ = std::exchange(peer.ends[0], -1);
    session_ = sealed_ = true;
    server_.driver_channels.emplace(socket_, this);
    return st::SUCCESS;
}

bool DriverHost::start(const char* image, const char* role, int image_fd) {
    if (active()) { errno = EBUSY; return false; }
    Channel work, commands;
    if (!work.open() || !commands.open() || ::fcntl(work.ends[0], F_SETFL, O_NONBLOCK) ||
        !server_.watch_fd(work.ends[0]) || !server_.watch_fd(commands.ends[0])) return false;
    pid_t pid;
    int error = spawn_driver(pid, image, role, work.ends[1], commands.ends[1], image_fd);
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
    server_.consoles.emplace(watch_, std::move(helper));
    socket_ = std::exchange(work.ends[0], -1);
    peer_ = std::exchange(commands.ends[0], -1);
    server_.driver_channels.emplace(socket_, this);
    server_.driver_channels.emplace(watch_, this);
    server_.driver_channels.emplace(peer_, this);
    return true;
}

void DriverHost::stop() {
    if (!active()) return;
    if (watch_ >= 0) {
        server_.driver_channels.erase(watch_);
        // EOF also stops the helper if Stop could not be queued. Leave its
        // pidfd with the server's asynchronous helper reaper until exit.
        if (sealed_) driver_io::send_work(socket_, {}, {}, {}, -1);
        server_.consoles.at(watch_)->deadline = Clock::now() + std::chrono::seconds(1);
        watch_ = -1;
    }
    server_.driver_channels.erase(socket_);
    server_.close_fd(socket_);
    if (peer_ >= 0) {
        server_.driver_channels.erase(peer_);
        server_.close_fd(peer_);
    }
    devices_.clear();
    ids_.clear();
    sealed_ = queued_ = writable_ = false;
}

void DriverHost::fail() {
    stop();
    lost();
}

bool DriverHost::arm(bool queued) {
    queued_ = queued;
    bool need = sealed_ && (session_ || watch_ >= 0) && queued;
    if (need == writable_) return true;
    epoll_event event{};
    event.data.fd = socket_;
    event.events = need ? EPOLLIN | EPOLLOUT : EPOLLIN;
    if (::epoll_ctl(server_.epoll_fd, EPOLL_CTL_MOD, socket_, &event)) {
        fail();
        return false;
    }
    writable_ = need;
    return true;
}

bool DriverHost::accept(driver_io::Completion completion) {
    auto& r = completion.result;
    if (sealed_) {
        // Only adapter notifications (no device ID or payload) may use id zero now.
        if (!r.id && (r.information || r.output_size)) return false;
        return receive(std::move(completion));
    }
    if (r.id) return false;
    if (r.status != st::SUCCESS) {
        if (!ok(r.status) && !r.output_size && !r.information) entry_status = r.status;
        return false;
    }
    if (!r.information) {
        if (r.output_size) return false;
        sealed_ = true;
        return registered() && arm(queued_);
    }
    if (!r.output_size || r.output_size > driver_io::InlineLimit || r.output_size % sizeof(char16_t)) return false;
    std::u16string name(r.output_size / sizeof(char16_t), 0);
    std::memcpy(name.data(), completion.output.bytes.data(), r.output_size);
    return driver_io::valid_name(name) && ids_.insert(r.information).second &&
           devices_.insert(driver_io::name_key(std::move(name))).second;
}

void DriverHost::dispatch(int fd, u32 events) {
    if (fd == peer_) {
        if ((events & EPOLLIN) && management(fd)) return;
        // The work socket may still hold the last completed IRPs. Leave it
        // to dispatch those records before reporting loss of the host.
        server_.driver_channels.erase(fd);
        server_.close_fd(peer_);
        return;
    }
    if (fd == watch_) {
        server_.driver_channels.erase(watch_);
        server_.reap_console(watch_);
        watch_ = -1;
        if (!arm(false)) return;
        events = EPOLLHUP;
    }
    // One record per direction per turn. Keep draining final results on HUP
    // but never wait for EOF from a descriptor inherited by another process.
    if (events & (EPOLLIN | EPOLLHUP | EPOLLERR)) {
        driver_io::Completion completion;
        auto progress = driver_io::receive_result(socket_, completion);
        if (progress == driver_io::Progress::Failed ||
            (progress == driver_io::Progress::Retry && (events & (EPOLLHUP | EPOLLERR))) ||
            (progress == driver_io::Progress::Done && !accept(std::move(completion)))) {
            if (active()) fail();
            return;
        }
        if (active() && !session_ && watch_ < 0) {
            char byte;
            if (::recv(socket_, &byte, 1, MSG_PEEK | MSG_DONTWAIT) <= 0) fail();
            return;
        }
    }
    if (writable_ && (events & EPOLLOUT) && !(events & (EPOLLHUP | EPOLLERR)) && !send_one(socket_) && active())
        fail();
}
} // namespace nt::server
