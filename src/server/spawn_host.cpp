#include "server_internal.hpp"
#include "host_spawn.hpp"

namespace nt::server {

int Server::spawn_detached(const char* host_kind, u64 pid, u64 auth, int output, int input) {
    return spawn_host(getpid(), instance_id, pid, auth, host_kind, system_root, g_verbose, input, output);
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
