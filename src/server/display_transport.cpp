#include "server_internal.hpp"
#include "frame_geometry.hpp"
#include <filesystem>
#include <spawn.h>
#include <sys/wait.h>

namespace nt::server {
Presentation::~Presentation() {
    if (socket >= 0) close(socket);
    if (child > 0) waitpid(child, nullptr, WNOHANG);
}

void Presentation::start(Server& srv) {
    if (socket >= 0 || child || Clock::now() < retry) return;
    const char* backend = getenv("NTEMU_DISPLAY");
    if ((backend && !strcmp(backend, "headless")) ||
        ((!backend || !strcmp(backend, "auto")) && !getenv("WAYLAND_DISPLAY") && !getenv("DISPLAY"))) {
        retry = Clock::time_point::max();
        return;
    }
    retry = Clock::now() + std::chrono::seconds(2);
    std::error_code error;
    auto exe = std::filesystem::read_symlink("/proc/self/exe", error).parent_path() / "ntdisplay";
    if (error || access(exe.c_str(), X_OK)) {
        retry = Clock::time_point::max();
        return;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pair[1], 3);
    posix_spawn_file_actions_addclosefrom_np(&actions, 4);
    char name[] = "ntdisplay";
    char* args[] = {name, nullptr};
    int err = posix_spawn(&child, exe.c_str(), &actions, nullptr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pair[1]);
    if (err) {
        child = 0;
        close(pair[0]);
        return;
    }
    socket = pair[0];
    output_deadline = Clock::now() + std::chrono::seconds(2);
    srv.watch_fd(socket);
}

// USER32 reads SERVERINFO directly, including before the first CreateWindow.
// Defer just this client's mapping reply, never the server's epoll loop.
bool Presentation::await_output(Server& srv, NtSession& s, Conn& conn) {
    if (!s.id || s.id != srv.ss.sessions.active_console_id || !outputs.empty()) return false;
    start(srv);
    if (retry == Clock::time_point::max()) {
        auto backend = getenv("NTEMU_DISPLAY"), value = getenv("NTEMU_HEADLESS_DPI");
        if (backend && !strcmp(backend, "headless") && value) {
            char* end;
            long dpi = strtol(value, &end, 10);
            if (!*end && dpi >= 96 && dpi <= 480) {
                DisplayPacket p{};
                p.kind = DisplayPacket::Output;
                p.flags = DisplayPacket::DevicePixels;
                p.hwnd = 1;
                p.width = 1920;
                p.height = 1080;
                p.scale = (dpi * 120 + 48) / 96;
                event(srv, s, p);
            }
        }
    }
    if (socket < 0 || Clock::now() >= output_deadline) return false;
    output_waiters[conn.fd] = conn.serial;
    return true;
}

void Presentation::disconnect(Server& srv) {
    srv.unwatch_fd(socket);
    close(socket);
    socket = -1;
    pending.clear();
    clip_connected = clip_pending = false;
    clip_revision = 0;
    clip_buffer.clear();
    for (auto& [hwnd, view] : views) {
        view.mapped = false;
        view.projection = 0;
    }
    output_for.clear();
    outputs.clear();
    retry = Clock::now() + std::chrono::seconds(2);
}

void Presentation::send(Server& srv, DisplayPacket p) {
    if (socket < 0) return;
    auto& view = views.at(p.hwnd);
    if (p.kind == DisplayPacket::Show) {
        if (!view.projection) view.projection = next_generation++;
        ++view.revision;
    }
    p.projection = view.projection;
    p.render_dpi = view.render_dpi;
    p.revision = view.revision;
    p.generation = view.generation;
    if (p.kind == DisplayPacket::Pixels && p.hwnd == caret_view) {
        p.caret = caret_rect;
        p.caret_mask = caret_mask;
    }
    if (p.kind == DisplayPacket::Hide) view.projection = 0;
    // A stalled compositor must not block NT waits or grow the control queue forever.
    if (pending.size() >= 1024) return disconnect(srv);
    pending.push_back(p);
    if (pending.size() == 1) flush(srv);
}

void Presentation::flush(Server& srv) {
    while (!pending.empty()) {
        auto& p = pending.front();
        iovec data{&p, sizeof(p)};
        msghdr msg{};
        msg.msg_iov = &data;
        msg.msg_iovlen = 1;
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        if (p.kind == DisplayPacket::Pixels) {
            auto it = views.find(p.hwnd);
            if (it == views.end() || it->second.fd < 0 || it->second.generation != p.generation ||
                it->second.width != p.width || it->second.height != p.height) {
                pending.pop_front();
                continue;
            }
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
            auto c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            c->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(c), &it->second.fd, sizeof(int));
        }
        if (sendmsg(socket, &msg, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) break;
            return disconnect(srv);
        }
        pending.pop_front();
    }
    epoll_event e{};
    e.events = EPOLLIN | (pending.empty() ? 0u : EPOLLOUT);
    e.data.fd = socket;
    epoll_ctl(srv.epoll_fd, EPOLL_CTL_MOD, socket, &e);
}

void Presentation::dispatch(Server& srv, NtSession& s, u32 events) {
    if (events & EPOLLOUT) flush(srv);
    for (int n = 0; n < 64 && socket >= 0; ++n) {
        DisplayPacket p{};
        auto count = recv(socket, &p, sizeof(p), MSG_DONTWAIT);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) break;
        if (count != sizeof(p)) return disconnect(srv);
        if (p.kind == DisplayPacket::Clipboard) {
            host_clipboard(p);
            continue;
        }
        if (p.kind == DisplayPacket::Output) {
            event(srv, s, p);
            continue;
        }
        auto it = views.find(p.hwnd);
        if (it == views.end() || !it->second.mapped) continue;
        if (p.projection && p.projection != it->second.projection) continue;
        auto w = s.windows.get(p.hwnd);
        if (!w) continue;
        if (p.kind != DisplayPacket::Configure) {
            event(srv, s, p);
            continue;
        }
        WindowRequest r{WindowOp::Position};
        r.window = *w;
        r.flags = 6;
        if (p.flags & 1) {
            r.flags = 4;
            r.window.x = p.x;
            r.window.y = p.y;
        }
        if (p.width > 0 && p.height > 0) {
            r.window.width = p.width;
            r.window.height = p.height;
        }
        constexpr u32 maximize = 0x01000000;
        if (!(p.flags & 1)) {
            if (p.wp & 1) r.window.style |= maximize;
            else r.window.style &= ~maximize;
        }
        if (p.flags & 4) {
            if (p.wp & 2) r.window.style |= 0x20000000;
            else r.window.style &= ~0x20000000u;
        }
        bool moved = w->x != r.window.x || w->y != r.window.y;
        bool resized = w->width != r.window.width || w->height != r.window.height || w->style != r.window.style;
        if (!moved && !resized) continue;
        auto result = s.windows.request(r, *s.user_table, w->pid, w->tid, s.input_desktop);
        if (result.error) continue;
        auto f = frame_insets(*w);
        if (moved) post(s, p.hwnd, 3, 0, u16(u32(w->x) + f.left) | ((u32(w->y) + f.top) << 16));
        if (resized) post(s, p.hwnd, 5, (w->style & 0x20000000) ? 1 : (w->style & maximize) ? 2 : 0,
                          u16(std::max(0, w->width - f.left - f.right)) |
                          (u32(std::max(0, w->height - f.top - f.bottom)) << 16));
        update(srv, s, *w, it->second, true);
    }
}

void Presentation::collect(Server& srv, NtSession& s, Clock::time_point& wake) {
    if (!output_waiters.empty()) {
        if (socket >= 0 && outputs.empty() && Clock::now() < output_deadline) {
            wake = std::min(wake, output_deadline);
        } else {
            for (auto [fd, serial] : output_waiters) {
                auto it = srv.ss.conns.find(fd);
                if (it == srv.ss.conns.end() || it->second->serial != serial) continue;
                BufOut out;
                out.w32(st::SUCCESS);
                srv.reply(*it->second, out, s.user_table->fd());
            }
            output_waiters.clear();
        }
    }
    collect_clipboard(srv);
    if (child && socket < 0) {
        if (waitpid(child, nullptr, WNOHANG) == child) child = 0;
        else wake = std::min(wake, Clock::now() + std::chrono::milliseconds(100));
    }
    for (auto it = views.begin(); it != views.end();) {
        auto& [hwnd, view] = *it;
        auto w = s.windows.get(hwnd);
        if (!w) {
            if (view.mapped) {
                DisplayPacket p{};
                p.kind = DisplayPacket::Hide;
                p.hwnd = hwnd;
                send(srv, p);
            }
            forget_window_messages(s, view.tid, hwnd);
            lost(srv, s, hwnd);
            it = views.erase(it);
            continue;
        }
        if (view.visible && !view.mapped && projectable(srv, s, *w)) {
            if (socket >= 0 || (!child && Clock::now() >= retry)) update(srv, s, *w, view);
            if (!view.mapped && !child) wake = std::min(wake, retry);
        }
        ++it;
    }
    collect_caret(srv, s, wake);
}
}  // namespace nt::server
