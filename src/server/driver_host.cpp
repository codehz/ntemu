#include "server_internal.hpp"
#include "driver_host.hpp"
#include "companion.hpp"
#include <locale.h>
#include <spawn.h>
#include <wctype.h>

namespace nt::server {
namespace {
struct Channel {
    int ends[2] = {-1, -1};
    ~Channel() { for (int fd : ends) if (fd >= 0) ::close(fd); }
    bool open() { return !::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends); }
};

int spawn_driver(pid_t& pid, const char* image, const char* role, u64 peer, int work, int commands) {
    auto exe = companion("ntemu-driver");
    auto id = std::to_string(peer);
    char* args[] = {exe.data(), const_cast<char*>(image), const_cast<char*>(role), peer ? id.data() : nullptr, nullptr};
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) return error;
    // The work pair was opened first, so the second child endpoint is above 3.
    error = posix_spawn_file_actions_adddup2(&actions, work, 3);
    if (!error && peer) error = posix_spawn_file_actions_adddup2(&actions, commands, 4);
    if (!error) error = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (!error) error = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
    if (!error) error = posix_spawn_file_actions_addclosefrom_np(&actions, peer ? 5 : 4);
    if (!error) error = ::posix_spawn(&pid, exe.c_str(), &actions, nullptr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

std::u16string folded(std::u16string name) {
    static locale_t unicode = newlocale(LC_CTYPE_MASK, "C.UTF-8", nullptr);
    if (!unicode) return upcase(std::move(name));
    for (auto& ch : name) ch = towupper_l(ch, unicode);
    return name;
}

bool valid_path(std::u16string_view path) {
    if (path.empty() || path.front() != u'\\' || path.back() == u'\\') return false;
    for (size_t i = 0; i < path.size(); ++i) {
        auto ch = path[i];
        if (!ch || (ch == u'\\' && i && path[i - 1] == ch)) return false;
        if (ch >= 0xd800 && ch <= 0xdfff) {
            if (ch >= 0xdc00 || ++i == path.size() || path[i] < 0xdc00 || path[i] > 0xdfff) return false;
        }
    }
    return true;
}
} // namespace

DriverHost::~DriverHost() { stop(); }

bool DriverHost::start(const char* image, const char* role, u64 peer) {
    if (active()) { errno = EBUSY; return false; }
    Channel work, commands;
    if (!work.open() || (peer && !commands.open()) || ::fcntl(work.ends[0], F_SETFL, O_NONBLOCK) ||
        !server_.watch_fd(work.ends[0])) return false;
    pid_t pid;
    int error = spawn_driver(pid, image, role, peer, work.ends[1], commands.ends[1]);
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
    if (peer_ >= 0) ::close(take_peer());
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
    bool need = sealed_ && watch_ >= 0 && queued;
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

const DriverHost::DeviceObject* DriverHost::resolve(std::u16string_view name) const {
    if (!sealed_) return nullptr;
    auto it = devices_.find(folded(std::u16string(name)));
    return it == devices_.end() ? nullptr : &it->second;
}

const DriverHost::DeviceObject* DriverHost::match(std::u16string path, u32& prefix) const {
    path = folded(std::move(path));
    const DeviceObject* best = nullptr;
    prefix = 0;
    for (auto& [name, device] : devices_) {
        if (name.size() <= prefix || !path.starts_with(name)) continue;
        if (path.size() != name.size() && path[name.size()] != u'\\') continue;
        best = &device;
        prefix = name.size();
    }
    return best;
}

bool DriverHost::accept(driver_io::Completion completion) {
    auto& r = completion.result;
    if (sealed_) {
        // Only adapter notifications (no device ID or payload) may use id zero now.
        if (!r.id && (r.information || r.output_size)) return false;
        return receive(std::move(completion));
    }
    if (r.id || r.status != st::SUCCESS) return false;
    if (!r.information) {
        if (r.output_size) return false;
        sealed_ = true;
        return registered() && arm(queued_);
    }
    if (!r.output_size || r.output_size > driver_io::InlineLimit || r.output_size % sizeof(char16_t)) return false;
    std::u16string name(r.output_size / sizeof(char16_t), 0);
    std::memcpy(name.data(), completion.output.bytes.data(), r.output_size);
    return valid_path(name) && ids_.insert(r.information).second &&
           devices_.emplace(folded(std::move(name)), DeviceObject{r.information}).second;
}

void DriverHost::dispatch(int fd, u32 events) {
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
        if (active() && watch_ < 0) {
            char byte;
            if (::recv(socket_, &byte, 1, MSG_PEEK | MSG_DONTWAIT) <= 0) fail();
            return;
        }
    }
    if (writable_ && (events & EPOLLOUT) && !(events & (EPOLLHUP | EPOLLERR)) && !send_one(socket_) && active())
        fail();
}
} // namespace nt::server
