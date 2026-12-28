#pragma once

namespace nt {
struct DisplayRole {
    wl_surface* surface{};
    xdg_surface* shell{};
    xdg_toplevel* top{};
    xdg_popup* popup{};
    bool configured{}, dismissed{}, mapped{};
    DisplayPacket state{}, configure{};

    void request_close() {
        DisplayPacket event{};
        event.kind = DisplayPacket::Message;
        event.hwnd = state.hwnd;
        event.message = 0x10; // WM_CLOSE, not destruction
        display_send(event);
    }

    void init(wl_compositor* compositor, xdg_wm_base* wm, const DisplayPacket& p, DisplayRole* parent) {
        surface = wl_compositor_create_surface(compositor);
        shell = xdg_wm_base_get_xdg_surface(wm, surface);
        static const xdg_surface_listener events = {
            [](void* data, xdg_surface* s, u32 serial) {
                auto& role = *static_cast<DisplayRole*>(data);
                xdg_surface_ack_configure(s, serial);
                role.configured = true;
                if (role.top) {
                    role.configure.kind = DisplayPacket::Configure;
                    role.configure.hwnd = role.state.hwnd;
                    display_send(role.configure);
                    role.configure.width = role.configure.height = 0;
                }
            }
        };
        xdg_surface_add_listener(shell, &events, this);
        if (temporary(p.role) && parent) {
            auto pos = xdg_wm_base_create_positioner(wm);
            xdg_positioner_set_size(pos, p.width, p.height);
            xdg_positioner_set_anchor_rect(pos, 0, 0, 1, 1);
            xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_TOP_LEFT);
            xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
            xdg_positioner_set_offset(pos, p.x, p.y);
            xdg_positioner_set_constraint_adjustment(pos, XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X |
                                                         XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y);
            popup = xdg_surface_get_popup(shell, parent->shell, pos);
            xdg_positioner_destroy(pos);
            static const xdg_popup_listener popup_events = {
                [](void*, xdg_popup*, int, int, int, int) {},
                [](void* data, xdg_popup*) {
                    auto& role = *static_cast<DisplayRole*>(data);
                    role.dismissed = true;
                    role.request_close();
                },
                nullptr
            };
            xdg_popup_add_listener(popup, &popup_events, this);
        } else {
            top = xdg_surface_get_toplevel(shell);
            static const xdg_toplevel_listener top_events = {
                [](void* data, xdg_toplevel*, int w, int h, wl_array* states) {
                    auto& p = static_cast<DisplayRole*>(data)->configure;
                    p.width = w;
                    p.height = h;
                    p.wp = 0;
                    auto values = static_cast<u32*>(states->data);
                    for (size_t i = 0; i < states->size / sizeof(u32); ++i) {
                        if (values[i] == XDG_TOPLEVEL_STATE_MAXIMIZED) p.wp |= 1;
                        if (values[i] == XDG_TOPLEVEL_STATE_FULLSCREEN) p.wp |= 2;
                        if (values[i] == XDG_TOPLEVEL_STATE_ACTIVATED) p.wp |= 4;
                    }
                },
                [](void* data, xdg_toplevel*) { static_cast<DisplayRole*>(data)->request_close(); },
                nullptr, nullptr
            };
            xdg_toplevel_add_listener(top, &top_events, this);
        }
    }
    void show(const DisplayPacket& p, DisplayRole* parent, DisplayIdentity& identity) {
        if (top) {
            identity.apply(top, p, state);
            if (p.owner != state.owner) xdg_toplevel_set_parent(top, parent ? parent->top : nullptr);
            if ((p.style ^ state.style) & 0x01000000) {
                if (p.style & 0x01000000) xdg_toplevel_set_maximized(top);
                else xdg_toplevel_unset_maximized(top);
            }
            if ((p.style & ~state.style) & 0x20000000) xdg_toplevel_set_minimized(top);
            if (!state.hwnd || ((p.style ^ state.style) & 0x40000) ||
                state.width != p.width || state.height != p.height) {
                bool fixed = !(p.style & 0x40000);
                xdg_toplevel_set_min_size(top, fixed ? p.width : 0, fixed ? p.height : 0);
                xdg_toplevel_set_max_size(top, fixed ? p.width : 0, fixed ? p.height : 0);
            }
        }
        state = p;
        wl_surface_commit(surface);
    }
    ~DisplayRole() {
        if (popup) xdg_popup_destroy(popup);
        if (top) xdg_toplevel_destroy(top);
        if (shell) xdg_surface_destroy(shell);
        if (surface) wl_surface_destroy(surface);
    }
};
} // namespace nt
