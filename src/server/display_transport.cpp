#include "server_internal.hpp"
#include "frame_geometry.hpp"
#include <filesystem>
#include <spawn.h>

namespace nt::server {
Presentation::~Presentation() {
    if (socket >= 0) close(socket);
}

void Presentation::start(Server& srv) {
    if (socket >= 0 || host.child || Clock::now() < retry) return;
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
    pid_t pid;
    int err = posix_spawn(&pid, exe.c_str(), &actions, nullptr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pair[1]);
    if (err) {
        close(pair[0]);
        return;
    }
    socket = pair[0];
    host.adopt(pid, Clock::now() + std::chrono::seconds(2));
    if (!srv.watch_fd(socket)) disconnect(srv);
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
    if (socket < 0 || host.ready || Clock::now() >= host.deadline) return false;
    output_waiters[conn.fd] = conn.serial;
    return true;
}

void Presentation::disconnect(Server& srv) {
    srv.unwatch_fd(socket);
    close(socket);
    socket = -1;
    host.terminate();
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

void Presentation::send(Server& srv, DisplayPacket p, std::shared_ptr<const CursorBitmap> bitmap) {
    if (socket < 0) return;
    auto& view = views.at(p.hwnd);
    // Also gate remap, output reprojection and caret damage on the first
    // complete frame. No Pixels source may export a work-in-progress fd.
    if (p.kind == DisplayPacket::Pixels && view.resizing) return;
    if (p.kind == DisplayPacket::Show) {
        if (!view.projection) view.projection = next_generation++;
        ++view.revision;
    }
    p.projection = view.projection;
    p.render_dpi = view.render_dpi;
    p.revision = view.revision;
    p.generation = view.generation;
    if (p.kind == DisplayPacket::Pixels) {
        if (view.layered_alpha) p.flags |= DisplayPacket::LayeredAlpha;
        else if (view.caption_alpha) p.flags |= DisplayPacket::CaptionAlpha;
        p.role = view.role;
        p.frame_mode = view.layered_alpha ? FrameMode::Classic :
                       view.role == WindowRole::Menu && view.frame_color ? view.requested : view.painted_mode;
        p.style = view.frame_style;
        p.exstyle = view.frame_exstyle;
        p.frame_color = view.frame_color;
    }
    if (p.kind == DisplayPacket::Pixels && p.hwnd == caret_view) {
        p.caret = caret_rect;
        p.caret_mask = caret_mask;
    }
    if (p.kind == DisplayPacket::Hide) view.projection = 0;
    // A stalled compositor must not block NT waits or grow the control queue forever.
    if (pending.size() >= 1024) return disconnect(srv);
    pending.emplace_back(p, std::move(bitmap));
    if (pending.size() == 1) flush(srv);
}

void Presentation::flush(Server& srv) {
    while (!pending.empty()) {
        auto& [p, bitmap] = pending.front();
        iovec data{&p, sizeof(p)};
        msghdr msg{};
        msg.msg_iov = &data;
        msg.msg_iovlen = 1;
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        int fd = bitmap ? bitmap->fd : -1;
        if (p.kind == DisplayPacket::Pixels) {
            auto it = views.find(p.hwnd);
            if (it == views.end() || it->second.fd < 0 || it->second.generation != p.generation ||
                it->second.width != p.width || it->second.height != p.height) {
                pending.pop_front();
                continue;
            }
            fd = it->second.fd;
        }
        if (fd >= 0) {
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
            auto c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            c->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        }
        auto count = sendmsg(socket, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (count < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) break;
            return disconnect(srv);
        }
        if (count != sizeof(p)) return disconnect(srv);
        pending.pop_front();
    }
    epoll_event e{};
    e.events = EPOLLIN | (pending.empty() ? 0u : EPOLLOUT);
    e.data.fd = socket;
    if (epoll_ctl(srv.epoll_fd, EPOLL_CTL_MOD, socket, &e)) disconnect(srv);
}

void Presentation::dispatch(Server& srv, NtSession& s, u32 events) {
    if (events & EPOLLOUT) flush(srv);
    for (int n = 0; n < 64 && socket >= 0; ++n) {
        DisplayPacket p{};
        iovec data{&p, sizeof(p)};
        // Display events carry no FDs. Leave msg_control empty so rights cause MSG_CTRUNC.
        msghdr msg{};
        msg.msg_iov = &data;
        msg.msg_iovlen = 1;
        auto count = recvmsg(socket, &msg, MSG_DONTWAIT);
        if (count < 0 && (errno == EINTR || errno == EAGAIN)) break;
        if (count != sizeof(p) || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) return disconnect(srv);
        if (p.kind == DisplayPacket::Clipboard) {
            host_clipboard(p);
            continue;
        }
        if (p.kind == DisplayPacket::Composition) {
            s.composition_available = p.flags & 1;
            s.resolve_frame();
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
        auto& view = it->second;
        constexpr u32 maximize = 0x01000000, minimize = 0x20000000;
        u32 style = w->style;
        bool move = p.flags & 1;
        if (!move) style = (style & ~maximize) | (p.wp & 1 ? maximize : 0);
        if (p.flags & 4) style = (style & ~minimize) | (p.wp & 2 ? minimize : 0);
        bool size = p.width > 0 && p.height > 0;
        Geometry g{p.x, p.y, size ? p.width : w->width, size ? p.height : w->height, move};
        if (!size && (w->style & (maximize | minimize)) && !(style & (maximize | minimize))) {
            // X11 can clear the state before ConfigureNotify. Wayland can
            // leave the restore size entirely up to the client.
            auto r = s.windows.placement(*w).normal;
            g = {r.left, r.top, i32(u32(r.right) - u32(r.left)), i32(u32(r.bottom) - u32(r.top)), true};
        }
        // Replacing the backing store before EndPaint rejects the in-flight
        // frame. Keep only the newest target, including a drag back to origin.
        if (size && style == w->style && view.resizing &&
            (!view.paints.empty() || view.client_ready || s.windows.dirty_tree(*s.user_table, w->hwnd)) &&
            (g.width != w->width || g.height != w->height)) {
            view.latest = g;
            // The deadline only permits replacing the backing store. It
            // never makes unfinished pixels eligible for presentation.
            if (view.resize_deadline == Clock::time_point{})
                view.resize_deadline = Clock::now() + std::chrono::milliseconds(100);
            continue;
        }
        if (size || style != w->style) view.resize_deadline = {};
        configure(srv, s, *w, view, g, style);
    }
}

void Presentation::configure(Server& srv, NtSession& s, const WindowInfo& w, View& view, Geometry g, u32 style) {
    bool moved = g.move && (w.x != g.x || w.y != g.y);
    bool resized = w.width != g.width || w.height != g.height || w.style != style;
    if (!moved && !resized) return;
    WindowRequest r{WindowOp::Position};
    r.window = w;
    r.flags = g.move ? 4 : 6;
    if (g.move) {
        r.window.x = g.x;
        r.window.y = g.y;
    }
    r.window.width = g.width;
    r.window.height = g.height;
    r.window.style = style;
    auto reply = s.windows.request(r, *s.user_table, w.pid, w.tid, s.input_desktop);
    if (reply.error) return;
    const auto& current = reply.window; // Server may have reflowed the menu bar.
    auto f = frame_insets(current);
    if (moved) post(s, current.hwnd, 3, 0, u16(u32(current.x) + f.left) | ((u32(current.y) + f.top) << 16));
    if (resized) post(s, current.hwnd, 5, (style & 0x20000000) ? 1 : (style & 0x01000000) ? 2 : 0,
                      u16(std::max(0, current.width - f.left - f.right)) |
                      (u32(std::max(0, current.height - f.top - f.bottom)) << 16));
    update(srv, s, current, view, true);
}

void Presentation::remove_view(Server& srv, NtSession& s, u64 hwnd) {
    auto it = views.find(hwnd);
    if (it != views.end() && it->second.mapped) {
        DisplayPacket p{};
        p.kind = DisplayPacket::Hide;
        p.hwnd = hwnd;
        send(srv, p);
    }
    lost(srv, s, hwnd);
    if (it != views.end()) views.erase(it);
}

void Presentation::collect(Server& srv, NtSession& s, Clock::time_point& wake) {
    if (!output_waiters.empty()) {
        if (socket >= 0 && !host.ready && Clock::now() < host.deadline) {
            wake = std::min(wake, host.deadline);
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
    if (host.child && socket < 0 && !host.reap())
        wake = std::min(wake, Clock::now() + std::chrono::milliseconds(100));
    for (auto it = views.begin(); it != views.end();) {
        auto& [hwnd, view] = *it;
        auto w = s.windows.get(hwnd);
        if (!w) {
            forget_window_messages(s, view.tid, hwnd);
            auto id = hwnd;
            ++it;
            remove_view(srv, s, id);
            continue;
        }
        if (view.mapped && view.requested != window_frame(*w, s.user_table->frame_mode()))
            update(srv, s, *w, view);
        if (view.resizing) collect_resize(srv, s, *w, view);
        if (view.resize_deadline != Clock::time_point{}) {
            if (!view.mapped) view.resize_deadline = {};
            else if (!view.resizing || Clock::now() >= view.resize_deadline ||
                     (view.paints.empty() && !view.client_ready && !s.windows.dirty_tree(*s.user_table, hwnd))) {
                view.resize_deadline = {};
                configure(srv, s, *w, view, view.latest, w->style);
            } else wake = std::min(wake, view.resize_deadline);
        }
        if (view.visible && !view.mapped && projectable(srv, s, *w)) {
            if (socket >= 0 || (!host.child && Clock::now() >= retry)) update(srv, s, *w, view);
            if (!view.mapped && !host.child) wake = std::min(wake, retry);
        }
        ++it;
    }
    if (cursor_deadline <= Clock::now()) update_cursor(srv, s);
    wake = std::min(wake, cursor_deadline);
    collect_caret(srv, s, wake);
}
}  // namespace nt::server
