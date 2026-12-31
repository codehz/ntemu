#include "display_backend.hpp"
#include <wayland-client.h>
#include <wayland-cursor.h>
#include "xdg-shell.h"
#include <climits>
#include "display_outputs.hpp"
#include "display_identity.hpp"
#include "frame_geometry.hpp"
#include "display_input.hpp"
#include "display_roles.hpp"
#include "display_buffers.hpp"
#include "display_wayland_clipboard.hpp"
#include "display_text_input.hpp"

namespace nt {
namespace {

struct Window : DisplayRole {
    DisplayScale scale;
    DisplayBuffers buffers;
};

struct Host {
    wl_registry* registry{};
    wl_compositor* compositor{};
    wl_subcompositor* subcompositor{};
    wl_shm* shm{};
    xdg_wm_base* wm{};
    wl_cursor_theme* theme{};
    wl_surface* cursor{};
    u32 cursor_serial{};
    int cursor_edge = -1;
    wl_surface* drag_icon{};
    wl_cursor_theme* drag_theme{};
    int drag_scale{};
    int hotspot_x{}, hotspot_y{};
    DisplayInput input;
    WaylandClipboard clipboard;
    DisplayTextInput text_input;
    DisplayIdentity identity;
    DisplayOutputs outputs;
    std::map<u64, Window> windows;

    void bind(u32 id, const char* type, u32 version) {
        if (!strcmp(type, wl_compositor_interface.name) && version >= 3) {
            compositor = static_cast<wl_compositor*>(wl_registry_bind(registry, id, &wl_compositor_interface, 3));
        } else if (!strcmp(type, wl_subcompositor_interface.name)) {
            subcompositor = static_cast<wl_subcompositor*>(wl_registry_bind(registry, id, &wl_subcompositor_interface, 1));
        } else if (!strcmp(type, wl_shm_interface.name)) {
            shm = static_cast<wl_shm*>(wl_registry_bind(registry, id, &wl_shm_interface, 1));
        } else if (!strcmp(type, xdg_wm_base_interface.name)) {
            wm = static_cast<xdg_wm_base*>(wl_registry_bind(registry, id, &xdg_wm_base_interface,
                                                           std::min(version, 2u))); // tiled edges
            static const xdg_wm_base_listener events = {
                [](void*, xdg_wm_base* wm, u32 serial) { xdg_wm_base_pong(wm, serial); }
            };
            xdg_wm_base_add_listener(wm, &events, this);
        } else if (!strcmp(type, wl_seat_interface.name)) {
            input.bind(registry, id, version);
            clipboard.attach(input.current_seat());
            text_input.attach(input.current_seat());
        } else if (!strcmp(type, wl_data_device_manager_interface.name)) {
            clipboard.bind(registry, id, version, input.current_seat());
        } else {
            if (auto ime = getenv("NTEMU_WAYLAND_IME"); ime && !strcmp(ime, "1"))
                text_input.bind(registry, id, type);
            outputs.bind(registry, id, type, version);
            identity.bind(registry, id, type);
        }
    }

    void remove(u32 id) {
        input.remove(id);
        clipboard.remove(id, input.current_seat());
        text_input.attach(input.current_seat());
        auto it = outputs.screens.find(id);
        if (it == outputs.screens.end()) return;
        for (auto& [hwnd, win] : windows) win.scale.entered.erase(it->second.output);
        auto p = it->second.info;
        p.width = p.height = 0;
        display_send(p);
        outputs.screens.erase(it);
        outputs.removed = true;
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
        clipboard.input = &input;
        clipboard.window = [this](wl_surface* surface) -> const DisplayPacket* {
            for (auto& [hwnd, win] : windows) if (win.surface == surface) return &win.state;
            return nullptr;
        };
        text_input.send = [this](wl_surface* surface, u32 unit) { input.commit(surface, unit); };
        input.lookup = [this](wl_surface* s, u32& dpi) -> u64 {
            for (auto& [hwnd, win] : windows) if (win.surface == s) {
                dpi = SurfaceUnits(win.state).dpi;
                return hwnd;
            }
            return 0;
        };
        wl_registry_add_listener(registry, &events, this);
        if (wl_display_roundtrip(display) < 0 || !compositor || !shm || !wm) return false;
        // ARGB8888 is mandatory for wl_shm. Report before publishing outputs.
        DisplayPacket capability{};
        capability.kind = DisplayPacket::Composition;
        capability.flags = 1;
        display_send(capability);
        theme = wl_cursor_theme_load(nullptr, 24, shm);
        input.cursor = [this](wl_pointer* pointer, u32 serial, u64 hwnd, int x, int y) {
            auto& p = windows.at(hwnd).state;
            auto m = frame_metrics(p.style, p.exstyle, p.render_dpi);
            int edge = m.sizing ? frame_edge(m, p.width, p.height, x, y) : 0;
            if (cursor_serial == serial && cursor_edge == edge) return;
            cursor_serial = serial;
            cursor_edge = edge;
            static constexpr const char* shapes[] = {"left_side", "right_side", "top_side", "top_left_corner",
                                                     "top_right_corner", "bottom_side", "bottom_left_corner", "bottom_right_corner"};
            auto arrow = theme && edge ? wl_cursor_theme_get_cursor(theme, shapes[edge - 10]) : nullptr;
            if (theme && !arrow) arrow = wl_cursor_theme_get_cursor(theme, "left_ptr");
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

    void stop_drag() {
        cursor_edge = -1;
        clipboard.stop_drag();
        if (drag_icon) wl_surface_destroy(drag_icon);
        drag_icon = nullptr;
        hotspot_x = hotspot_y = 0;
    }

    void drag_cursor(Window& origin, const DisplayPacket& p) {
        if (!drag_icon) {
            drag_icon = wl_compositor_create_surface(compositor);
            if (!clipboard.start_drag(origin.surface, drag_icon, p)) {
                stop_drag();
                return;
            }
            int scale = std::clamp(int(origin.scale.current + 60) / 120, 1, 8);
            if (scale != drag_scale) {
                if (drag_theme) wl_cursor_theme_destroy(drag_theme);
                drag_theme = wl_cursor_theme_load(nullptr, 24 * scale, shm);
                drag_scale = scale;
            }
        }
        if (!drag_theme) return;
        // The guest OLE source owns feedback; no drop effect is implied
        // by starting the compositor's pointer transport.
        for (auto name : {"default", "left_ptr"}) {
            auto shape = wl_cursor_theme_get_cursor(drag_theme, name);
            if (!shape || !shape->image_count) continue;
            auto image = shape->images[0];
            int scale = image->width % drag_scale || image->height % drag_scale ? 1 : drag_scale;
            int x = image->hotspot_x / scale, y = image->hotspot_y / scale;
            wl_surface_set_buffer_scale(drag_icon, scale);
            wl_surface_attach(drag_icon, wl_cursor_image_get_buffer(image), hotspot_x - x, hotspot_y - y);
            wl_surface_damage(drag_icon, 0, 0, image->width, image->height);
            wl_surface_commit(drag_icon);
            hotspot_x = x;
            hotspot_y = y;
            break;
        }
    }

    void hide(u64 hwnd) {
        auto it = windows.find(hwnd);
        if (it == windows.end()) return;
        for (;;) {
            auto child = std::find_if(windows.begin(), windows.end(), [hwnd](auto& entry) {
                return (entry.second.popup || entry.second.overlay) && entry.second.state.owner == hwnd;
            });
            if (child == windows.end()) break;
            hide(child->first);
        }
        if (input.drag_origin == it->second.surface && !clipboard.awaiting_finish()) stop_drag();
        clipboard.forget(it->second.surface);
        text_input.forget(it->second.surface);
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
        // A drag image follows the guest pointer in the capture surface's
        // coordinate space. An xdg_toplevel cannot be positioned, and an
        // xdg_popup would have to be recreated on every motion.
        bool overlay = p.role == WindowRole::DragImage;
        if (overlay && (!parent || !subcompositor)) return hide(p.hwnd);
        if (it != windows.end()) {
            auto& old = it->second.state;
            if (bool(it->second.overlay) != overlay || (overlay && old.owner != p.owner) ||
                bool(it->second.popup) != (temporary(p.role) && !overlay && parent) ||
                (it->second.popup && (old.owner != p.owner || old.render_dpi != p.render_dpi ||
                    (!(p.flags & 2) && (old.x != p.x || old.y != p.y ||
                                        old.width != p.width || old.height != p.height))))) hide(p.hwnd);
        }
        auto& win = windows[p.hwnd];
        if (!win.surface) {
            if (overlay) {
                win.surface = wl_compositor_create_surface(compositor);
                win.overlay = wl_subcompositor_get_subsurface(subcompositor, win.surface, parent->surface);
                wl_subsurface_set_desync(win.overlay);
                auto empty = wl_compositor_create_region(compositor);
                wl_surface_set_input_region(win.surface, empty);
                wl_region_destroy(empty);
                win.configured = true;
            } else win.init(compositor, wm, p, parent);
            win.scale.init(win.surface, outputs);
            if (win.top) {
                for (auto& [id, child] : windows) {
                    if (child.top && child.state.owner == p.hwnd) xdg_toplevel_set_parent(child.top, win.top);
                }
            }
        }
        if (overlay) {
            SurfaceUnits units(p), owner(parent->state);
            wl_subsurface_set_position(win.overlay, units.logical(p.x) - owner.logical(parent->state.x),
                                                    units.logical(p.y) - owner.logical(parent->state.y));
            // Subsurface positions take effect on the parent commit.
            parent->properties = true;
        }
        // Default (null) input covers the entire surface, including invisible
        // resize margins and clipped corners outside the visible frame.
        // An overflow label covers the pointer. Keep motion and clicks on
        // the underlying control without disabling interactive tooltips.
        if (win.state.transparent_tooltip() != p.transparent_tooltip()) {
            auto region = p.transparent_tooltip() ? wl_compositor_create_region(compositor) : nullptr;
            wl_surface_set_input_region(win.surface, region);
            if (region) wl_region_destroy(region);
        }
        win.show(p, parent, identity);
    }

    bool receive() {
        return receive_packet([&](const DisplayPacket& p, int fd) {
            if (p.kind == DisplayPacket::Clipboard) return clipboard.receive(p);
            if (p.kind == DisplayPacket::Capture && !p.wp) {
                if (clipboard.awaiting_finish()) input.end_drag();
                else stop_drag();
            }
            if (p.kind == DisplayPacket::Hide) hide(p.hwnd);
            else if (p.kind == DisplayPacket::Show && p.hwnd != p.owner) show(p);
            else if (auto it = windows.find(p.hwnd); it != windows.end()) {
                auto& win = it->second;
                if (p.kind == DisplayPacket::DragCursor) drag_cursor(win, p);
                if (p.caret_mask) {
                    SurfaceUnits units(win.state);
                    auto r = p.caret;
                    text_input.caret(win.surface, {units.logical(r.left), units.logical(r.top),
                                                  units.logical(r.right), units.logical(r.bottom)});
                }
                if (fd >= 0 && p.render_dpi == win.state.render_dpi &&
                    p.width == win.state.width && p.height == win.state.height) win.buffers.update(win.state, p, fd);
                else if (win.top && (p.kind == DisplayPacket::Move || p.kind == DisplayPacket::Resize))
                    input.drag(win.top, p);
            }
        });
    }

    bool present(Window& win) {
        if (!win.configured || win.dismissed) return true;
        if (win.overlay && !win.mapped && !win.buffers.pending.right) return true;
        if (win.popup) {
            auto& parent = windows.at(win.state.owner);
            if (!parent.mapped && !present(parent)) return false;
            if (!parent.mapped) return true;
        }
        win.scale.update(outputs, win.state);
        return win.buffers.commit(shm, win, win.scale);
    }

    int run(wl_display* display) {
        if (!init(display)) return 1;
        for (;;) {
            if (wl_display_dispatch_pending(display) < 0) return 1;
            if (drag_icon && !clipboard.drag_source) stop_drag();
            input.repeat();
            outputs.publish();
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
            clipboard.update(input.selection_serial);
            if (!flush_events()) return 1;
            pollfd fds[2 + WaylandClipboard::slots] = {{wl_display_get_fd(display), POLLIN, 0}, {channel, POLLIN, 0}};
            int timeout = input.timeout();
            auto count = clipboard.prepare(fds + 2, timeout);
            if (!outgoing.empty()) fds[1].events |= POLLOUT;
            if (wl_display_flush(display) < 0) {
                if (errno != EAGAIN) return 1;
                fds[0].events |= POLLOUT;
            }
            if (poll(fds, 2 + count, timeout) < 0) {
                if (errno == EINTR) continue;
                return 1;
            }
            if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) return 1;
            if ((fds[0].revents & POLLIN) && wl_display_dispatch(display) < 0) return 1;
            if (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) return 0;
            if ((fds[1].revents & POLLIN) && !receive()) return 0;
            clipboard.dispatch(fds + 2, count, input.selection_serial.has_value());
        }
    }

    ~Host() {
        stop_drag();
        if (drag_theme) wl_cursor_theme_destroy(drag_theme);
        while (!windows.empty()) hide(windows.begin()->first);
        text_input.shutdown();
        clipboard.shutdown();
        input.shutdown();
        if (cursor) wl_surface_destroy(cursor);
        if (theme) wl_cursor_theme_destroy(theme);
        if (wm) xdg_wm_base_destroy(wm);
        if (shm) wl_shm_destroy(shm);
        if (subcompositor) wl_subcompositor_destroy(subcompositor);
        if (compositor) wl_compositor_destroy(compositor);
        if (registry) wl_registry_destroy(registry);
    }
};
} // namespace

} // namespace nt

int run_wayland() {
    auto display = wl_display_connect(nullptr);
    if (!display) return 1;
    int status = nt::Host{}.run(display);
    wl_display_disconnect(display);
    return status;
}
