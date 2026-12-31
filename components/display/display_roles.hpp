#pragma once

namespace nt {
struct DisplayRole {
    wl_surface* surface{};
    xdg_surface* shell{};
    xdg_toplevel* top{};
    xdg_popup* popup{};
    wl_subsurface* overlay{};
    bool configured{}, dismissed{}, mapped{};
    bool awaiting_ack{}, resizing{}, properties{};
    u32 latest_serial{};
    int target_width{}, target_height{};
    bool tiled{}, maximized{};

    // Targets, buffers and input include the resize margins. Only xdg-shell
    // sizes and parent-relative origins use the visible window rectangle.
    static int margin(const DisplayPacket& p, bool maximized) {
        if (p.frame_mode != FrameMode::Composited || maximized) return 0;
        SurfaceUnits units(p);
        return units.logical(frame_margin(p.style & ~0x01000000u, p.exstyle, units.dpi));
    }
    int inset() const {
        return std::min({margin(state, maximized), (target_width - 1) / 2, target_height - 1});
    }

    int fixed_width = -1, fixed_height = -1;
    void commit() {
        if (top) {
            int w = 0, h = 0;
            if (!(state.style & 0x40000)) {
                SurfaceUnits units(state);
                w = units.size(state.width);
                h = units.size(state.height);
                int m = std::min({margin(state, maximized), (w - 1) / 2, h - 1});
                w -= 2 * m;
                h -= m;
            }
            if (fixed_width != w || fixed_height != h) {
                xdg_toplevel_set_min_size(top, w, h);
                xdg_toplevel_set_max_size(top, w, h);
                fixed_width = w;
                fixed_height = h;
            }
        }
        if (awaiting_ack) xdg_surface_ack_configure(shell, latest_serial);
        awaiting_ack = properties = false;
        wl_surface_commit(surface);
    }
    DisplayPacket state{}, configure{};
    DisplayRole* popup_parent{};

    void request_close() {
        DisplayPacket event{};
        event.kind = DisplayPacket::Message;
        event.hwnd = state.hwnd;
        // A tracked menu has no WndProc to handle WM_CLOSE. Dismiss its whole chain.
        event.message = state.role == WindowRole::Menu ? 0x1f : 0x10; // WM_CANCELMODE / WM_CLOSE
        display_send(event);
    }

    void init(wl_compositor* compositor, xdg_wm_base* wm, const DisplayPacket& p, DisplayRole* parent) {
        surface = wl_compositor_create_surface(compositor);
        shell = xdg_wm_base_get_xdg_surface(wm, surface);
        static const xdg_surface_listener events = {
            [](void* data, xdg_surface*, u32 serial) {
                auto& role = *static_cast<DisplayRole*>(data);
                role.latest_serial = serial;
                role.awaiting_ack = true;
                role.configured = true;
                if (role.top || (role.popup && role.configure.width > 0)) {
                    role.configure.kind = DisplayPacket::Configure;
                    role.configure.hwnd = role.state.hwnd;
                    role.configure.projection = role.state.projection;
                    SurfaceUnits units(role.state);
                    // Keep the compositor's logical request separate from the
                    // rounded guest echo. Zero leaves that axis to the client.
                    int m = margin(role.state, role.maximized);
                    auto expand = [](int& size, int extra) {
                        if (size > 0) size = std::min(size, INT_MAX - extra) + extra;
                    };
                    expand(role.configure.width, 2 * m);
                    expand(role.configure.height, m);
                    if (role.configure.width > 0) role.target_width = role.configure.width;
                    if (role.configure.height > 0) role.target_height = role.configure.height;
                    if (role.popup) {
                        auto& parent = role.popup_parent->state;
                        SurfaceUnits owner(parent);
                        auto desktop = [&](int offset, int start, int previous) {
                            int logical = owner.logical(start) + offset;
                            return logical == units.logical(previous) ? previous : density_edge(logical, 96, units.dpi);
                        };
                        role.configure.flags = 1;
                        role.configure.x = desktop(role.configure.x + role.popup_parent->inset(), parent.x, role.state.x);
                        role.configure.y = desktop(role.configure.y, parent.y, role.state.y);
                    }
                    role.configure.width = units.guest(role.configure.width, role.state.width);
                    role.configure.height = units.guest(role.configure.height, role.state.height);
                    display_send(role.configure);
                    role.configure.width = role.configure.height = 0;
                }
            }
        };
        xdg_surface_add_listener(shell, &events, this);
        if (temporary(p.role) && parent) {
            popup_parent = parent;
            auto pos = xdg_wm_base_create_positioner(wm);
            SurfaceUnits units(p), owner(parent->state);
            xdg_positioner_set_size(pos, units.size(p.width), units.size(p.height));
            xdg_positioner_set_anchor_rect(pos, 0, 0, 1, 1);
            xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_TOP_LEFT);
            xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
            // Show carries desktop coordinates; xdg offsets are parent-local.
            xdg_positioner_set_offset(pos, units.logical(p.x) - owner.logical(parent->state.x) - parent->inset(),
                                           units.logical(p.y) - owner.logical(parent->state.y));
            xdg_positioner_set_constraint_adjustment(pos, XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X |
                                                         XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y);
            popup = xdg_surface_get_popup(shell, parent->shell, pos);
            xdg_positioner_destroy(pos);
            static const xdg_popup_listener popup_events = {
                [](void* data, xdg_popup*, int x, int y, int w, int h) {
                    auto& p = static_cast<DisplayRole*>(data)->configure;
                    p.x = x; p.y = y;
                    p.width = w; p.height = h;
                },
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
                    auto& role = *static_cast<DisplayRole*>(data);
                    auto& p = role.configure;
                    role.resizing = false;
                    role.tiled = false;
                    p.width = w;
                    p.height = h;
                    p.wp = 0;
                    auto values = static_cast<u32*>(states->data);
                    for (size_t i = 0; i < states->size / sizeof(u32); ++i) {
                        if (values[i] == XDG_TOPLEVEL_STATE_RESIZING) role.resizing = true;
                        if (values[i] == XDG_TOPLEVEL_STATE_MAXIMIZED) p.wp |= 1;
                        if (values[i] == XDG_TOPLEVEL_STATE_FULLSCREEN) p.wp |= 2;
                        if (values[i] == XDG_TOPLEVEL_STATE_ACTIVATED) p.wp |= 4;
                        if (values[i] >= XDG_TOPLEVEL_STATE_TILED_LEFT &&
                            values[i] <= XDG_TOPLEVEL_STATE_TILED_BOTTOM) role.tiled = true;
                    }
                    role.maximized = p.wp & 3;
                },
                [](void* data, xdg_toplevel*) { static_cast<DisplayRole*>(data)->request_close(); },
                nullptr, nullptr
            };
            xdg_toplevel_add_listener(top, &top_events, this);
        }
    }
    void show(const DisplayPacket& p, DisplayRole* parent, DisplayIdentity& identity) {
        if (!configured) maximized = p.style & 0x01000000;
        if (top) {
            identity.apply(top, p, state);
            if (p.owner != state.owner) xdg_toplevel_set_parent(top, parent ? parent->top : nullptr);
            if ((p.style ^ state.style) & 0x01000000) {
                if (p.style & 0x01000000) xdg_toplevel_set_maximized(top);
                else xdg_toplevel_unset_maximized(top);
            }
            if ((p.style & ~state.style) & 0x20000000) xdg_toplevel_set_minimized(top);
        }
        // Host echoes may describe an earlier step of the drag. Only an
        // independent guest resize can replace the compositor's destination.
        if (!state.hwnd || (!(p.flags & 2) && !resizing &&
            (p.width != state.width || p.height != state.height))) {
            SurfaceUnits units(p);
            target_width = units.size(p.width);
            target_height = units.size(p.height);
        }
        bool initial = !state.hwnd;
        state = p;
        properties = true;
        if (initial) commit();
    }
    ~DisplayRole() {
        if (overlay) wl_subsurface_destroy(overlay);
        if (popup) xdg_popup_destroy(popup);
        if (top) xdg_toplevel_destroy(top);
        if (shell) xdg_surface_destroy(shell);
        if (surface) wl_surface_destroy(surface);
    }
};
} // namespace nt
