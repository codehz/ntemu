#include "server_internal.hpp"
#include "host_spawn.hpp"
#include <sys/un.h>
#include <climits>

namespace nt::server {
namespace {

struct ConsoleDescriptors {
    int transfer;
    int fds[4] = {-1, -1, -1, -1};

    ~ConsoleDescriptors() {
        if (transfer >= 0) ::close(transfer);
        for (int fd : fds) if (fd >= 0) ::close(fd);
    }

    bool receive_tty() {
        alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(fds))]{};
        char tag = 0;
        iovec data{&tag, 1};
        msghdr msg{};
        msg.msg_iov = &data;
        msg.msg_iovlen = 1;
        msg.msg_control = rights;
        msg.msg_controllen = sizeof(rights);
        ssize_t n;
        do n = ::recvmsg(transfer, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); while (n < 0 && errno == EINTR);
        if (n < 0) return false;
        // Adopt installed rights even on malformed or truncated records.
        size_t bytes = 0;
        for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
            auto size = c->cmsg_len - CMSG_LEN(0);
            std::memcpy(reinterpret_cast<char*>(fds) + bytes, CMSG_DATA(c), size);
            bytes += size;
        }
        return n == 1 && tag == 'T' && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) && bytes == sizeof(fds);
    }
};

bool console_path(const std::string& sock, pid_t pid) {
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    std::string prefix = xdg && *xdg ? xdg : "/tmp";
    prefix += "/ntemu-con-" + std::to_string(::getuid()) + "/c-" + std::to_string(pid) + "-";
    return sock.size() < sizeof(sockaddr_un::sun_path) && sock.starts_with(prefix) && sock.ends_with(".sock") &&
           sock.find_first_not_of("0123456789-", prefix.size()) == sock.size() - 5;
}

} // namespace

void Server::spawn_console(Conn& conn, BufIn& in, int in_fd) {
    using proto::ConsoleMode;
    ConsoleDescriptors descriptors{in_fd};
    auto respond = [&](NTSTATUS status, const std::string& error) {
        BufOut out;
        out.w32(status);
        out.wbytes(error);
        reply(conn, out);
    };
    // AttachProcess has authenticated the host, but boot has not yet sent
    // SetProcessReady when a top-level CUI image allocates its console.
    auto caller = ss.procs.find(conn.pid);
    ucred peer{};
    socklen_t length = sizeof(peer);
    // Session 0 service workers can create CUI children (e.g. COM activation),
    // but must never open an interactive terminal on the desktop.
    auto mode = static_cast<ConsoleMode>(in.r32());
    if ((conn.host_socket && !(mode == ConsoleMode::Hidden && services.contains(conn.pid))) ||
        caller == ss.procs.end() || caller->second->exited || !caller->second->system_kind.empty() ||
        ::getsockopt(conn.fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) || peer.pid <= 0 ||
        static_cast<u64>(peer.pid) != caller->second->host_pid)
        return respond(st::ACCESS_DENIED, "invalid console caller");
    auto log = in.r32();
    auto sock = in.rbytes();
    if (!in.ok || in.at != in.n || mode > ConsoleMode::Terminal || log > INT_MAX || in_fd < 0 ||
        !console_path(sock, peer.pid)) return respond(st::INVALID_PARAMETER, "invalid console launch");

    pid_t child;
    if (mode == ConsoleMode::Terminal) {
        if (!caller->second->proc->session_id) return respond(st::ACCESS_DENIED, "noninteractive session");
        std::string error;
        child = spawn_terminal(sock, log, error);
        if (child < 0) return respond(st::UNSUCCESSFUL, error);
    } else {
        bool tty = mode == ConsoleMode::Tty;
        if (tty && !descriptors.receive_tty()) return respond(st::INVALID_PARAMETER, "invalid console descriptors");
        auto& fds = descriptors.fds;
        child = spawn_host(getpid(), instance_id, 0, 0, tty ? "console-tty" : "console", system_root,
                           log, fds[0], fds[1], fds[2], -1, tty ? fds[3] : in_fd, sock);
        if (child < 0) return respond(st::UNSUCCESSFUL, std::strerror(errno));
    }
    auto helper = std::make_unique<HostSupervisor>();
    helper->adopt(child);
    if (!helper->watch(*this)) return respond(st::UNSUCCESSFUL, "cannot supervise console host");
    int watch = helper->exit_watch;
    consoles.emplace(watch, std::move(helper));
    respond(st::SUCCESS, {});
}

bool Server::reap_console(int fd) {
    auto it = consoles.find(fd);
    if (it == consoles.end()) return false;
    if (it->second->reap()) consoles.erase(it);
    return true;
}

int Server::spawn_detached(const char* host_kind, u64 pid, u64 auth, int output, int input) {
    return spawn_host(getpid(), instance_id, pid, auth, host_kind, system_root, g_verbose, input, output,
                      -1, -1, g_verbose ? STDERR_FILENO : -1);
}

// The dispatcher brokers only connections. Never wait for DWrite startup or
// a font request here: the guest itself uses this server during both.
void Server::connect_font(Conn& conn) {
    if (!font.child) {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair))
            return reply_status(conn, st::NO_MEMORY);
        auto pid = spawn_host(getpid(), instance_id, 0, 0, "font", system_root, g_verbose, -1, pair[1]);
        ::close(pair[1]);
        font_control = pair[0];
        font.adopt(pid);
        if (!font.watch(*this)) {
            stop_font();
            return reply_status(conn, st::UNSUCCESSFUL);
        }
        font.mark_ready();
    }
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair))
        return reply_status(conn, st::NO_MEMORY);
    bool queued = proto::send_message(font_control, Op::ConnectFont, {}, pair[1]);
    ::close(pair[1]);
    if (queued) {
        BufOut out;
        out.w32(st::SUCCESS);
        out.w64(font.generation);
        reply(conn, out, pair[0]);
    } else reply_status(conn, st::UNSUCCESSFUL);
    ::close(pair[0]);
}

void Server::stop_font() {
    close_fd(font_control);
    font.stop();
}

void Server::start_theme() {
    auto& session = ss.sessions.entries.at(ss.sessions.active_console_id);
    const char* frame = std::getenv("NTEMU_FRAME");
    if (frame && !std::strcmp(frame, "composited")) {
        session.request_composition = true;
        const char* backend = std::getenv("NTEMU_DISPLAY");
        session.composition_available = backend && !std::strcmp(backend, "headless");
        LOG_INFO("[frame] composited requested; using classic until Aero is active");
    } else if (frame && std::strcmp(frame, "basic")) {
        LOG_INFO("[frame] invalid NTEMU_FRAME; using basic when Aero is active");
    }
    const char* enabled = std::getenv("NTEMU_THEME");
    if (!enabled || std::strcmp(enabled, "1")) return;
    int pipe[2];
    if (::pipe2(pipe, O_CLOEXEC | O_NONBLOCK)) return;
    auto pid = spawn_host(getpid(), instance_id, 0, 0, "theme", system_root, g_verbose, -1, pipe[1]);
    ::close(pipe[1]);
    theme_ready = pipe[0];
    theme.adopt(pid, Clock::now() + std::chrono::seconds(15));
    if (!theme.watch(*this)) {
        stop_theme();
        return;
    }
    watch_fd(theme_ready);
}

void Server::finish_theme_start(bool ready) {
    if (theme_ready < 0) return;
    close_fd(theme_ready);
    if (!ready) {
        LOG_INFO("[theme] publisher unavailable; continuing with classic controls");
        theme.terminate();
    } else theme.mark_ready();
    for (auto [fd, serial] : theme_waiters) {
        auto it = ss.conns.find(fd);
        if (it == ss.conns.end() || it->second->serial != serial) continue;
        std::vector<u8> empty;
        BufIn in(empty);
        handle(*it->second, Op::UserShared, in, -1);
    }
    theme_waiters.clear();
}

// Only called after pidfd readiness or outside the dispatcher.
void Server::stop_theme() {
    close_fd(theme_ready);
    theme.stop();
}

} // namespace nt::server
