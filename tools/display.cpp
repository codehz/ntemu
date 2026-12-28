#include "display.hpp"
#include <cerrno>
#include <deque>
#include <poll.h>
#include <sys/socket.h>
#include <wayland-client.h>
#include <wayland-cursor.h>
#include "xdg-shell.h"
#include "display_buffers.hpp"
#include "display_identity.hpp"
#include "display_input.hpp"
#include "display_outputs.hpp"
#include "display_roles.hpp"

namespace nt {
namespace {
constexpr int channel = 3;
std::deque<DisplayPacket> outgoing;

struct Window : DisplayRole {
    DisplayScale scale;
    DisplayBuffers buffers;
};

struct Host {
    wl_registry* registry{};
    wl_compositor* compositor{};
    wl_shm* shm{};
    xdg_wm_base* wm{};
    wl_cursor_theme* theme{};
    wl_surface* cursor{};
    DisplayInput input;
    DisplayIdentity identity;
    DisplayOutputs outputs;
    std::map<u64, Window> windows;

    void bind(u32 id, const char* type, u32 version) {
        if (!strcmp(type, wl_compositor_interface.name) && version >= 3) {
            compositor = static_cast<wl_compositor*>(wl_registry_bind(registry, id, &wl_compositor_interface, 3));
        } else if (!strcmp(type, wl_shm_interface.name)) {
            shm = static_cast<wl_shm*>(wl_registry_bind(registry, id, &wl_shm_interface, 1));
        } else if (!strcmp(type, xdg_wm_base_interface.name)) {
            wm = static_cast<xdg_wm_base*>(wl_registry_bind(registry, id, &xdg_wm_base_interface, 1));
            static const xdg_wm_base_listener events = {
                [](void*, xdg_wm_base* wm, u32 serial) { xdg_wm_base_pong(wm, serial); }
            };
            xdg_wm_base_add_listener(wm, &events, this);
        } else if (!strcmp(type, wl_seat_interface.name)) {
            input.bind(registry, id, version);
        } else {
            outputs.bind(registry, id, type, version);
            identity.bind(registry, id, type);
        }
    }

    void remove(u32 id) {
        input.remove(id);
        auto it = outputs.screens.find(id);
        if (it == outputs.screens.end()) return;
        for (auto& [hwnd, win] : windows) win.scale.entered.erase(it->second.output);
        auto p = it->second.info;
        p.width = p.height = 0;
        display_send(p);
        outputs.screens.erase(it);
    }

    bool init(wl_display* display) {
        registry = wl_display_get_registry(display);
        static const wl_registry_listener events = {
            [](void* data, wl_registry*, u32 id, const char* type, u32 version) {
                static_cast<Host*>(data)->bind(id, type, version);
            },
            [](void* data, wl_registry*, u32 id) { static_cast<Host*>(data)->remove(id); }
        };
        input.send = display_send;
        input.lookup = [this](wl_surface* s, u32& scale) -> u64 {
            scale = 120; // Wayland pointer coordinates already use guest logical units.
            for (auto& [hwnd, win] : windows) if (win.surface == s) return hwnd;
            return 0;
        };
        wl_registry_add_listener(registry, &events, this);
        if (wl_display_roundtrip(display) < 0 || !compositor || !shm || !wm) return false;
        theme = wl_cursor_theme_load(nullptr, 24, shm);
        input.cursor = [this](wl_pointer* pointer, u32 serial) {
            auto arrow = theme ? wl_cursor_theme_get_cursor(theme, "left_ptr") : nullptr;
            if (!arrow || !arrow->image_count) return;
            auto image = arrow->images[0];
            if (!cursor) cursor = wl_compositor_create_surface(compositor);
            wl_pointer_set_cursor(pointer, serial, cursor, image->hotspot_x, image->hotspot_y);
            wl_surface_attach(cursor, wl_cursor_image_get_buffer(image), 0, 0);
            wl_surface_damage(cursor, 0, 0, image->width, image->height);
            wl_surface_commit(cursor);
        };
        return wl_display_roundtrip(display) >= 0;
    }

    void hide(u64 hwnd) {
        auto it = windows.find(hwnd);
        if (it == windows.end()) return;
        for (;;) {
            auto child = std::find_if(windows.begin(), windows.end(), [hwnd](auto& entry) {
                return entry.second.popup && entry.second.state.owner == hwnd;
            });
            if (child == windows.end()) break;
            hide(child->first);
        }
        input.forget(it->second.surface);
        windows.erase(it);
    }

    void show(const DisplayPacket& p) {
        if (p.width <= 0 || p.height <= 0 || int64_t(p.width) * p.height > INT_MAX / 4) {
            hide(p.hwnd);
            return;
        }
        auto owner = windows.find(p.owner);
        auto parent = owner == windows.end() ? nullptr : &owner->second;
        auto it = windows.find(p.hwnd);
        if (it != windows.end()) {
            auto& old = it->second.state;
            if (bool(it->second.popup) != (temporary(p.role) && parent) ||
                (it->second.popup && (old.owner != p.owner || old.x != p.x || old.y != p.y ||
                                       old.width != p.width || old.height != p.height))) hide(p.hwnd);
        }
        auto& win = windows[p.hwnd];
        if (!win.surface) {
            win.init(compositor, wm, p, parent);
            win.scale.init(win.surface, outputs);
            if (win.top) {
                for (auto& [id, child] : windows) {
                    if (child.top && child.state.owner == p.hwnd) xdg_toplevel_set_parent(child.top, win.top);
                }
            }
        }
        win.buffers.resize(p.width, p.height);
        win.show(p, parent, identity);
    }

    bool receive() {
        DisplayPacket p{};
        iovec io{&p, sizeof(p)};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))];
        msghdr msg{};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto n = recvmsg(channel, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0) return errno == EINTR || errno == EAGAIN;
        int fd = -1;
        bool valid = n == sizeof(p) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
        for (auto c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
            auto fds = reinterpret_cast<int*>(CMSG_DATA(c));
            size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (size_t i = 0; i < count; ++i) {
                if (fd == -1) fd = fds[i];
                else { close(fds[i]); valid = false; }
            }
        }
        valid = valid && ((fd >= 0) == (p.kind == DisplayPacket::Pixels));
        if (valid && p.hwnd) {
            p.title[sizeof(p.title) - 1] = p.app[sizeof(p.app) - 1] = 0;
            if (p.kind == DisplayPacket::Hide) hide(p.hwnd);
            else if (p.kind == DisplayPacket::Show && p.hwnd != p.owner) show(p);
            else if (auto it = windows.find(p.hwnd); it != windows.end()) {
                auto& win = it->second;
                if (fd >= 0) win.buffers.update(p, fd);
                else if (win.top && (p.kind == DisplayPacket::Move || p.kind == DisplayPacket::Resize))
                    input.drag(win.top, p);
            }
        }
        if (fd >= 0) close(fd);
        return valid;
    }

    bool present(Window& win) {
        if (!win.configured || win.dismissed) return true;
        if (win.popup) {
            auto& parent = windows.at(win.state.owner);
            if (!parent.mapped && !present(parent)) return false;
            if (!parent.mapped) return true;
        }
        win.scale.update(win.surface, outputs, win.state);
        if (!win.buffers.commit(shm, win.surface, win.scale.current)) return false;
        win.mapped = true;
        return true;
    }

    int run(wl_display* display) {
        if (!init(display)) return 1;
        for (;;) {
            if (wl_display_dispatch_pending(display) < 0) return 1;
            input.repeat();
            for (auto& [name, s] : outputs.screens) s.publish();
            for (auto it = windows.begin(); it != windows.end();) {
                auto& win = it->second;
                if (win.dismissed) {
                    hide(it->first);
                    it = windows.begin();
                    continue;
                }
                if (!present(win)) return 1;
                ++it;
            }
            while (!outgoing.empty()) {
                auto n = send(channel, &outgoing.front(), sizeof(DisplayPacket), MSG_DONTWAIT | MSG_NOSIGNAL);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && errno == EAGAIN) break;
                if (n != sizeof(DisplayPacket)) return 1;
                outgoing.pop_front();
            }
            pollfd fds[] = {{wl_display_get_fd(display), POLLIN, 0}, {channel, POLLIN, 0}};
            if (!outgoing.empty()) fds[1].events |= POLLOUT;
            if (wl_display_flush(display) < 0) {
                if (errno != EAGAIN) return 1;
                fds[0].events |= POLLOUT;
            }
            if (poll(fds, 2, input.timeout()) < 0) {
                if (errno == EINTR) continue;
                return 1;
            }
            if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) return 1;
            if ((fds[0].revents & POLLIN) && wl_display_dispatch(display) < 0) return 1;
            if (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) return 0;
            if ((fds[1].revents & POLLIN) && !receive()) return 0;
        }
    }

    ~Host() {
        while (!windows.empty()) hide(windows.begin()->first);
        input.shutdown();
        if (cursor) wl_surface_destroy(cursor);
        if (theme) wl_cursor_theme_destroy(theme);
        if (wm) xdg_wm_base_destroy(wm);
        if (shm) wl_shm_destroy(shm);
        if (compositor) wl_compositor_destroy(compositor);
        if (registry) wl_registry_destroy(registry);
    }
};
} // namespace

void display_send(const DisplayPacket& p) { outgoing.push_back(p); }
} // namespace nt

int main() {
    auto display = wl_display_connect(nullptr);
    if (!display) return 1;
    int status = nt::Host{}.run(display);
    wl_display_disconnect(display);
    return status;
}
