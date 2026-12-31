#include "display_x11_dpi.hpp"
#include "display_x11_outputs.hpp"
#include <xcb/shape.h>
#include "frame_geometry.hpp"
#include "display_x11_input.hpp"
#include "display_x11_surface.hpp"
#include "display_x11_bitmap_cursor.hpp"
#include "display_backend.hpp"
#include "display_x11_clipboard.hpp"
#include "display_x11_drag.hpp"
#include <xcb/xcb.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace nt {
namespace {
// Optional local diagnostics. Report actual X events, never map requests.
void report_x11(u32 xid, int x, int y, int width, int height, const char* event = "map") {
    const char* path = std::getenv("NTEMU_X11_OBSERVER");
    sockaddr_un addr{};
    if (!path || !*path || std::strlen(path) >= sizeof(addr.sun_path)) return;
    addr.sun_family = AF_UNIX;
    std::strcpy(addr.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return;
    char data[128];
    int n = std::snprintf(data, sizeof(data), "%s %d %u %d %d %d %d", event, getpid(), xid, x, y, width, height);
    sendto(fd, data, n, MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    close(fd);
}

struct XWindow {
    xcb_window_t xid{};
    bool unmanaged{};
    int margin{};
    bool configure{}, mapped{}, expose{};
    int actual_width{}, actual_height{};
    int cursor_edge{};
    u32 cursor_id = 32512; // Current SetCursor ordinal; 0 hides.
    bool cursor_override = false; // flags 1: explicit, bypasses host resize edges.
    CursorFrames<XBitmapCursor> bitmap;
    XDpi dpi;
    XSurface surface;
    DisplayPacket state{};
};

struct XHost {
    xcb_connection_t* c;
    xcb_screen_t* screen;
    XDpi desktop{c, screen};
    XInput input;
    XOutputs outputs{c, screen, desktop};
    const i32& origin_x = outputs.origin_x;
    const i32& origin_y = outputs.origin_y;
    std::map<u64, XWindow> windows;
    std::map<xcb_window_t, u64> handles;
    std::map<std::string, xcb_atom_t, std::less<>> atoms;
    XClipboard clipboard{c, screen->root, [this](const char* name) { return atom(name); }};
    XDrag drag{c, screen->root, [this](const char* name) { return atom(name); }};

    XExtensions extensions;
    xcb_atom_t compositor{};
    u8 selection_event{};
    bool composited{}, gtk_extents{};
    u8 depth = screen->root_depth;
    xcb_visualid_t visual = screen->root_visual;
    xcb_colormap_t colormap = screen->default_colormap;
#ifdef HAVE_XCB_PRESENT
    u8 present_opcode{};
#endif
    XHost(xcb_connection_t* connection, xcb_screen_t* root, int index)
        : c(connection), screen(root), input(c, index) {
#ifdef HAVE_XCB_PRESENT
        auto ext = xcb_get_extension_data(c, &xcb_present_id);
        if (ext && ext->present) {
            auto version = xcb_present_query_version_reply(c, xcb_present_query_version(c, 1, 0), nullptr);
            if (version && version->major_version >= 1) present_opcode = ext->major_opcode;
            free(version);
        }
#endif
        select_visual();
        extensions.init(c, visual);
        gtk_extents = supports_extents();
        if (depth == 32 && extensions.argb) {
            compositor = atom(("_NET_WM_CM_S" + std::to_string(index)).c_str());
#ifdef HAVE_XCB_XFIXES
            // Subscribe before querying ownership, independently of clipboard support.
            auto fixes = xcb_get_extension_data(c, &xcb_xfixes_id);
            if (compositor && fixes && fixes->present) {
                auto version = xcb_xfixes_query_version_reply(c, xcb_xfixes_query_version(c, 2, 0), nullptr);
                if (version && version->major_version >= 2) {
                    selection_event = fixes->first_event + XCB_XFIXES_SELECTION_NOTIFY;
                    xcb_xfixes_select_selection_input(c, screen->root, compositor,
                        XCB_XFIXES_SELECTION_EVENT_MASK_SET_SELECTION_OWNER |
                        XCB_XFIXES_SELECTION_EVENT_MASK_SELECTION_WINDOW_DESTROY |
                        XCB_XFIXES_SELECTION_EVENT_MASK_SELECTION_CLIENT_CLOSE);
                }
                free(version);
            }
#endif
        }
        auto owner = compositor ? xcb_get_selection_owner_reply(c, xcb_get_selection_owner(c, compositor), nullptr) : nullptr;
        composition(owner && owner->owner, true);
        free(owner);
        outputs.start();
    }

    void select_visual() {
        for (auto d = xcb_screen_allowed_depths_iterator(screen); d.rem; xcb_depth_next(&d)) {
            if (d.data->depth != 32) continue;
            for (auto v = xcb_depth_visuals_iterator(d.data); v.rem; xcb_visualtype_next(&v)) {
                if (v.data->_class != XCB_VISUAL_CLASS_TRUE_COLOR || v.data->red_mask != 0xff0000 ||
                    v.data->green_mask != 0xff00 || v.data->blue_mask != 0xff) continue;
                auto id = xcb_generate_id(c);
                auto error = xcb_request_check(c, xcb_create_colormap_checked(c, XCB_COLORMAP_ALLOC_NONE,
                                                                             id, screen->root, v.data->visual_id));
                if (error) { free(error); continue; }
                visual = v.data->visual_id;
                depth = 32;
                colormap = id;
                extensions.argb = true;
                return;
            }
        }
    }

    xcb_atom_t atom(const char* name) {
        auto it = atoms.find(name);
        if (it != atoms.end()) return it->second;
        auto r = xcb_intern_atom_reply(c, xcb_intern_atom(c, false, strlen(name), name), nullptr);
        if (!r) return XCB_NONE;
        auto id = r->atom;
        free(r);
        atoms.emplace(name, id);
        return id;
    }

    void property(xcb_window_t id, const char* name, xcb_atom_t type, std::initializer_list<u32> values) {
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, id, atom(name), type, 32, values.size(), values.begin());
    }

    bool unmanaged(WindowRole role) const {
        if (role == WindowRole::DragImage) return true;
        const char* mode = getenv("NTEMU_X11_WINDOW_MODE");
        if (mode && !strcmp(mode, "managed")) return false;
        return temporary(role) || (mode && !strcmp(mode, "unmanaged"));
    }

    void hints(XWindow& w, const DisplayPacket& p) {
        const auto& dpi = w.dpi;
        std::string identity(p.app);
        identity += '\0';
        identity += p.app;
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, w.xid, XCB_ATOM_WM_CLASS, XCB_ATOM_STRING,
                            8, identity.size() + 1, identity.c_str());
        property(w.xid, "_NET_WM_PID", XCB_ATOM_CARDINAL, {u32(getpid())});
        static constexpr const char* types[] = {"NORMAL", "DIALOG", "UTILITY", "POPUP_MENU", "COMBO", "TOOLTIP", "DND"};
        auto type = std::string("_NET_WM_WINDOW_TYPE_") + types[unsigned(p.role)];
        property(w.xid, "_NET_WM_WINDOW_TYPE", XCB_ATOM_ATOM, {atom(type.c_str())});
        property(w.xid, "_MOTIF_WM_HINTS", atom("_MOTIF_WM_HINTS"), {2, 0, 0, 0, 0});
        property(w.xid, "WM_HINTS", XCB_ATOM_WM_HINTS,
                 {1, u32(!(p.exstyle & 0x08000000) && !temporary(p.role)), 0, 0, 0, 0, 0, 0, 0});
        property(w.xid, "WM_NORMAL_HINTS", XCB_ATOM_WM_SIZE_HINTS,
                 {1, u32(dpi.host(p.x)) + origin_x, u32(dpi.host(p.y)) + origin_y, u32(dpi.host(p.width)), u32(dpi.host(p.height)),
                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
        auto owner = windows.find(p.owner);
        if (owner != windows.end()) property(w.xid, "WM_TRANSIENT_FOR", XCB_ATOM_WINDOW, {owner->second.xid});
        else xcb_delete_property(c, w.xid, XCB_ATOM_WM_TRANSIENT_FOR);
    }

    void wm(xcb_window_t id, const char* name, std::initializer_list<u32> data) {
        xcb_client_message_event_t ev{};
        ev.response_type = XCB_CLIENT_MESSAGE;
        ev.format = 32;
        ev.window = id;
        ev.type = atom(name);
        std::copy(data.begin(), data.end(), ev.data.data32);
        xcb_send_event(c, false, screen->root, XCB_EVENT_MASK_SUBSTRUCTURE_REDIRECT |
                       XCB_EVENT_MASK_SUBSTRUCTURE_NOTIFY, reinterpret_cast<const char*>(&ev));
    }

    void state_changed(XWindow& w) {
        auto key = atom("_NET_WM_STATE");
        auto reply = xcb_get_property_reply(c, xcb_get_property(c, false, w.xid, key, XCB_ATOM_ATOM, 0, 64), nullptr);
        if (!reply) return;
        auto data = static_cast<u32*>(xcb_get_property_value(reply));
        auto end = data + xcb_get_property_value_length(reply) / 4;
        auto has = [&](const char* name) { return std::find(data, end, atom(name)) != end; };
        DisplayPacket p{};
        p.kind = DisplayPacket::Configure;
        p.hwnd = w.state.hwnd;
        p.projection = w.state.projection;
        p.flags = 4;
        if (has("_NET_WM_STATE_MAXIMIZED_VERT") && has("_NET_WM_STATE_MAXIMIZED_HORZ")) p.wp |= 1;
        if (has("_NET_WM_STATE_HIDDEN")) p.wp |= 2;
        free(reply);
        display_send(p);
    }

    void transient(XWindow& w) {
        auto owner = windows.find(w.state.owner);
        if (owner == windows.end()) {
            xcb_delete_property(c, w.xid, XCB_ATOM_WM_TRANSIENT_FOR);
            return;
        }
        property(w.xid, "WM_TRANSIENT_FOR", XCB_ATOM_WINDOW, {owner->second.xid});
        if (w.state.role == WindowRole::Dialog)
            wm(w.xid, "_NET_WM_STATE", {u32(bool(owner->second.state.style & 0x08000000)),
                                        atom("_NET_WM_STATE_MODAL"), 0, 1});
    }

    void shape(XWindow& w, const DisplayPacket& p) {
        const auto& dpi = w.dpi;
        auto ext = xcb_get_extension_data(c, &xcb_shape_id);
        if (!ext || !ext->present) return;
        xcb_rectangle_t rects[kMaxWindowRects];
        unsigned n = 0;
        for (unsigned i = 0; i < std::min(p.count, kMaxWindowRects); ++i) {
            auto r = p.region[i];
            int x = std::max(0, r.left), y = std::max(0, r.top);
            int right = std::min(p.width, r.right), bottom = std::min(p.height, r.bottom);
            if (right <= x || bottom <= y) continue;
            x = dpi.edge(x);
            y = dpi.edge(y);
            right = std::min(dpi.edge(right), dpi.host(p.width));
            bottom = std::min(dpi.edge(bottom), dpi.host(p.height));
            if (right > x && bottom > y) rects[n++] = {i16(x), i16(y), u16(right - x), u16(bottom - y)};
        }
        if (p.shaped) xcb_shape_rectangles(c, XCB_SHAPE_SO_SET, XCB_SHAPE_SK_BOUNDING, XCB_CLIP_ORDERING_UNSORTED,
                                          w.xid, 0, 0, n, rects);
        else xcb_shape_mask(c, XCB_SHAPE_SO_SET, XCB_SHAPE_SK_BOUNDING, w.xid, 0, 0, XCB_NONE);
        if (p.transparent_tooltip() || (p.exstyle & 0x80020) == 0x80020 || ((p.layer_flags & 2) && !p.alpha))
            xcb_shape_rectangles(c, XCB_SHAPE_SO_SET, XCB_SHAPE_SK_INPUT, XCB_CLIP_ORDERING_UNSORTED, w.xid, 0, 0, 0, nullptr);
        else xcb_shape_mask(c, XCB_SHAPE_SO_SET, XCB_SHAPE_SK_INPUT, w.xid, 0, 0, XCB_NONE);
    }

    bool supports_extents() {
        auto query = xcb_get_property(c, false, screen->root, atom("_NET_SUPPORTED"), XCB_ATOM_ATOM, 0, 1024);
        auto reply = xcb_get_property_reply(c, query, nullptr);
        if (!reply) return false;
        auto list = static_cast<u32*>(xcb_get_property_value(reply));
        auto end = list + xcb_get_property_value_length(reply) / 4;
        bool supported = std::find(list, end, atom("_GTK_FRAME_EXTENTS")) != end;
        free(reply);
        return supported;
    }

    void extents(XWindow& w) {
        const auto& p = w.state;
        int margin = composited && gtk_extents && !w.unmanaged && p.frame_mode == FrameMode::Composited
            ? pixel_margin(p, w.dpi.dpi) : 0;
        if (margin == w.margin) return;
        w.margin = margin;
        if (margin) property(w.xid, "_GTK_FRAME_EXTENTS", XCB_ATOM_CARDINAL, {u32(margin), u32(margin), 0, u32(margin)});
        else xcb_delete_property(c, w.xid, atom("_GTK_FRAME_EXTENTS"));
    }

    void composition(bool active, bool initial = false) {
        if (!initial && active == composited) return;
        composited = active;
        DisplayPacket p{};
        p.kind = DisplayPacket::Composition;
        p.flags = active;
        display_send(p);
        for (auto& [id, w] : windows) {
            w.surface.composition(active);
            extents(w);
        }
    }

    void show(const DisplayPacket& p) {
        const auto dpi = desktop.window(p.render_dpi);
        if (p.width <= 0 || p.height <= 0 || dpi.host(p.width) > 32768 || dpi.host(p.height) > 32768) return;
        auto& w = windows[p.hwnd];
        bool rescale = w.dpi.render != dpi.render || w.dpi.dpi != dpi.dpi;
        w.dpi = dpi;
        if (rescale && w.bitmap.current->serial) {
            w.bitmap.current->scale(screen->root, dpi, extensions.cursor_format);
            apply_cursor(w);
        }
        bool create = !w.xid;
        if (create) {
            w.xid = xcb_generate_id(c);
            handles.emplace(w.xid, p.hwnd);
            w.unmanaged = unmanaged(p.role);
            // Retain the overlap until the guest publishes the new generation.
            u32 attrs[] = {0, XCB_GRAVITY_NORTH_WEST, w.unmanaged,
                           XCB_EVENT_MASK_EXPOSURE | XCB_EVENT_MASK_PROPERTY_CHANGE | XInput::mask, colormap};
            xcb_create_window(c, depth, w.xid, screen->root, u32(dpi.host(p.x)) + origin_x, u32(dpi.host(p.y)) + origin_y,
                              dpi.host(p.width), dpi.host(p.height),
                              0, XCB_WINDOW_CLASS_INPUT_OUTPUT, visual, XCB_CW_BORDER_PIXEL | XCB_CW_BIT_GRAVITY |
                              XCB_CW_OVERRIDE_REDIRECT | XCB_CW_EVENT_MASK | XCB_CW_COLORMAP, attrs);
            w.actual_width = dpi.host(p.width);
            w.actual_height = dpi.host(p.height);
            w.surface.init(c, w.xid, depth, extensions, w.state, w.actual_width, w.actual_height);
#ifdef HAVE_XCB_PRESENT
            if (present_opcode) w.surface.subscribe(c, w.xid);
#endif
            property(w.xid, "WM_PROTOCOLS", XCB_ATOM_ATOM, {atom("WM_DELETE_WINDOW")});
#ifdef HAVE_XCB_SYNC
            if (!w.unmanaged && extensions.sync) {
                if (auto counter = w.surface.enable_sync()) {
                    property(w.xid, "_NET_WM_SYNC_REQUEST_COUNTER", XCB_ATOM_CARDINAL, {counter});
                    auto request = atom("_NET_WM_SYNC_REQUEST");
                    xcb_change_property(c, XCB_PROP_MODE_APPEND, w.xid, atom("WM_PROTOCOLS"), XCB_ATOM_ATOM, 32, 1, &request);
                }
            }
#endif
            drag.advertise(w.xid);
        }
        if (create || rescale || w.state.owner != p.owner || w.state.role != p.role || w.state.exstyle != p.exstyle)
            hints(w, p);
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, w.xid, atom("_NET_WM_NAME"), atom("UTF8_STRING"),
                            8, strlen(p.title), p.title);
        auto changed = w.state.style ^ p.style;
        // A managed WM snapshots its own restore rectangle at maximize time.
        // Configuring to the monitor bounds first would poison that snapshot.
        // Plain X servers without an EWMH manager still need explicit geometry.
        bool wm_transition = !w.unmanaged && (changed & 0x01000000);
        if (wm_transition) {
            auto query = xcb_get_property(c, false, screen->root, atom("_NET_SUPPORTED"), XCB_ATOM_ATOM, 0, 1024);
            auto supported = xcb_get_property_reply(c, query, nullptr);
            wm_transition = false;
            if (supported) {
                auto list = static_cast<u32*>(xcb_get_property_value(supported));
                auto end = list + xcb_get_property_value_length(supported) / 4;
                wm_transition = std::find(list, end, atom("_NET_WM_STATE_MAXIMIZED_VERT")) != end &&
                                std::find(list, end, atom("_NET_WM_STATE_MAXIMIZED_HORZ")) != end;
                free(supported);
            }
        }
        if (!create && !(p.flags & 2) && !wm_transition) {
            bool move = rescale || p.x != w.state.x || p.y != w.state.y;
            bool size = rescale || p.width != w.state.width || p.height != w.state.height;
            u32 values[] = {u32(dpi.host(p.x)) + origin_x, u32(dpi.host(p.y)) + origin_y,
                            u32(dpi.host(p.width)), u32(dpi.host(p.height))};
            if (move || size) xcb_configure_window(c, w.xid, (move ? 3 : 0) | (size ? 12 : 0), values + (move ? 0 : 2));
        }
        bool owner_changed = create || p.owner != w.state.owner;
        auto ex_changed = p.exstyle ^ w.state.exstyle;
        if (p.shaped || w.state.shaped || create || ex_changed || p.alpha != w.state.alpha || p.layer_flags != w.state.layer_flags)
            shape(w, p);
        if (p.alpha != w.state.alpha || p.layer_flags != w.state.layer_flags)
            property(w.xid, "_NET_WM_WINDOW_OPACITY", XCB_ATOM_CARDINAL,
                     {(p.layer_flags & 2) ? p.alpha * 0x01010101u : ~0u});
        w.surface.color_key(p);
#ifdef HAVE_XIM
        auto caret = w.state.caret;
#endif
        w.state = p;
#ifdef HAVE_XIM
        w.state.caret = caret; // Only Pixels carries the surface-local caret.
#endif
        if (create) w.surface.composition(composited);
        extents(w);
        outputs.scale(p, dpi);
        if (create) xcb_map_window(c, w.xid);
        if (owner_changed) transient(w);
        if (create || (changed & 0x08000000)) {
            for (auto& [id, child] : windows) if (child.state.owner == p.hwnd) transient(child);
        }
        if (!w.unmanaged && (ex_changed & 8))
            wm(w.xid, "_NET_WM_STATE", {u32(bool(p.exstyle & 8)), atom("_NET_WM_STATE_ABOVE"), 0, 1});
        if (!w.unmanaged && !(p.flags & 2)) {
            if (changed & 0x01000000) wm(w.xid, "_NET_WM_STATE", {u32(bool(p.style & 0x01000000)),
                atom("_NET_WM_STATE_MAXIMIZED_VERT"), atom("_NET_WM_STATE_MAXIMIZED_HORZ"), 1});
            if (changed & 0x20000000) {
                if (p.style & 0x20000000) wm(w.xid, "WM_CHANGE_STATE", {3});
                else xcb_map_window(c, w.xid);
            }
        }
    }

    void apply_cursor(const XWindow& w) {
        input.frame_cursor(w.xid, screen, w.cursor_override ? 0 : w.cursor_edge, w.cursor_id, w.bitmap.current->id);
    }

    void receive(const DisplayPacket& p, int fd) {
        if (p.kind == DisplayPacket::Clipboard) return clipboard.receive(p);
        if (p.kind == DisplayPacket::Show) return show(p);
        auto it = windows.find(p.hwnd);
        if (it == windows.end() || it->second.state.projection != p.projection) return;
        const auto& dpi = it->second.dpi;
        auto& w = it->second;
        if (p.kind == DisplayPacket::Stack) {
            if (p.wp == ~0ull || p.wp == ~1ull || p.wp == 1)
                wm(w.xid, "_NET_WM_STATE", {u32(p.wp == ~0ull), atom("_NET_WM_STATE_ABOVE"), 0, 1});
            auto sibling = windows.find(p.wp);
            if (sibling != windows.end() && sibling->first != p.hwnd) {
                u32 values[] = {sibling->second.xid, XCB_STACK_MODE_BELOW};
                if (w.unmanaged && sibling->second.unmanaged)
                    xcb_configure_window(c, w.xid, XCB_CONFIG_WINDOW_SIBLING | XCB_CONFIG_WINDOW_STACK_MODE, values);
                else wm(w.xid, "_NET_RESTACK_WINDOW", {1, values[0], values[1]});
            } else {
                u32 mode = p.wp == 1 ? XCB_STACK_MODE_BELOW : XCB_STACK_MODE_ABOVE;
                xcb_configure_window(c, w.xid, XCB_CONFIG_WINDOW_STACK_MODE, &mode);
            }
        }
        if (p.kind == DisplayPacket::Move || p.kind == DisplayPacket::Resize) {
            static constexpr u32 directions[] = {8, 1, 5, 8, 7, 0, 6, 8, 3, 2, 4};
            auto pos = xcb_query_pointer_reply(c, xcb_query_pointer(c, w.xid), nullptr);
            if (pos && p.wp < std::size(directions)) {
                drag.lost(w.xid);
                input.ungrab();
                wm(w.xid, "_NET_WM_MOVERESIZE", {u32(pos->root_x), u32(pos->root_y), directions[p.wp], 1, 1});
            }
            free(pos);
        }
        if (p.kind == DisplayPacket::Cursor) {
            if (p.flags & DisplayPacket::BitmapCursor) {
                if (!w.bitmap.select(c, p, fd)) return;
                w.bitmap.current->scale(screen->root, dpi, extensions.cursor_format);
                w.cursor_id = 32512;
            } else {
                w.bitmap.clear();
                w.cursor_id = u32(p.wp);
            }
            w.cursor_override = p.flags & 1;
            apply_cursor(w);
        }
        if (p.kind == DisplayPacket::Capture) {
            if (!p.wp) drag.lost(w.xid);
            input.capture(w.xid, w.state, p.wp);
            if (p.wp) apply_cursor(w);
        }
        if (p.kind == DisplayPacket::DragCursor && p.count) {
            drag.offer(w.xid, p);
        }
        if (p.kind == DisplayPacket::Warp)
            xcb_warp_pointer(c, XCB_NONE, screen->root, 0, 0, 0, 0, u32(dpi.host(p.x)) + origin_x, u32(dpi.host(p.y)) + origin_y);
        if (p.kind == DisplayPacket::Pixels && p.render_dpi == w.state.render_dpi &&
            w.state.width == p.width && w.state.height == p.height) {
#ifdef HAVE_XIM
            input.xim.caret(w.xid, w.state, {dpi.edge(p.caret.left), dpi.edge(p.caret.top),
                                             dpi.edge(p.caret.right), dpi.edge(p.caret.bottom)});
#endif
            w.surface.update(p, fd, dpi);
        }
        if (p.kind == DisplayPacket::Hide) {
            drag.hide(w.xid);
#ifdef HAVE_XIM
            input.xim.leave(w.xid);
#endif
            input.capture(w.xid, w.state, false);
            handles.erase(w.xid);
            xcb_destroy_window(c, w.xid);
            windows.erase(it);
        }
    }

    void event(xcb_generic_event_t* e) {
#ifdef HAVE_XCB_XFIXES
        if (selection_event && e->response_type == selection_event) {
            auto change = reinterpret_cast<xcb_xfixes_selection_notify_event_t*>(e);
            if (change->window == screen->root && change->selection == compositor) {
                composition(change->owner != XCB_NONE);
                return;
            }
        }
#endif
        if (e->response_type == XCB_PROPERTY_NOTIFY) {
            auto change = reinterpret_cast<xcb_property_notify_event_t*>(e);
            if (change->window == screen->root && change->atom == atom("_NET_SUPPORTED")) {
                gtk_extents = supports_extents();
                for (auto& [id, w] : windows) extents(w);
                return;
            }
        }
#ifdef HAVE_XIM
        if (input.xim.filter(e)) return;
#endif
        if (drag.event(e, [&](xcb_window_t xid) -> XWindow* {
                auto it = handles.find(xid);
                return it == handles.end() ? nullptr : &windows.at(it->second);
            }, [&](xcb_window_t xid, bool accepted) { input.drag_cursor(xid, screen, accepted); })) return;
        if (clipboard.event(e)) return;
        auto type = e->response_type & 127;
        if (type && type == extensions.shm_event && !(e->response_type & 128)) {
            auto done = reinterpret_cast<xcb_shm_completion_event_t*>(e);
            for (auto& [id, w] : windows) w.surface.uploaded(done->shmseg, e->full_sequence);
            return;
        }
#ifdef HAVE_XCB_PRESENT
        if (type == XCB_GE_GENERIC && present_opcode) {
            auto ge = reinterpret_cast<xcb_ge_generic_event_t*>(e);
            if (ge->extension == present_opcode && ge->event_type == XCB_PRESENT_COMPLETE_NOTIFY &&
                sizeof(*ge) + size_t(ge->length) * 4 >= sizeof(xcb_present_complete_notify_event_t)) {
                auto& done = *reinterpret_cast<xcb_present_complete_notify_event_t*>(e);
                auto it = handles.find(done.window);
                if (it != handles.end()) {
                    auto& surface = windows.at(it->second).surface;
                    if (surface.complete(done)) report_x11(done.window, 0, 0, 0, 0, "present");
                }
            }
            return;
        }
#endif
        if (!type) {
            auto err = reinterpret_cast<xcb_generic_error_t*>(e);
#ifdef HAVE_XCB_PRESENT
            if (err->major_code == present_opcode)
                for (auto& [id, w] : windows) w.surface.failed(err->full_sequence);
#endif
            fprintf(stderr, "ntdisplay: X error %u on request %u\n", err->error_code, err->major_code);
            return;
        }
        if (outputs.event(e)) {
            for (auto& [id, w] : windows) {
                const auto& dpi = w.dpi;
                if (dpi.dpi != desktop.dpi) {
                    outputs.scale(w.state, dpi);
                    continue;
                }
                auto pos = xcb_translate_coordinates_reply(c, xcb_translate_coordinates(c, w.xid, screen->root, 0, 0), nullptr);
                if (!pos) continue;
                auto p = w.state;
                p.kind = DisplayPacket::Configure;
                p.flags = 1;
                p.x = dpi.guest(pos->dst_x - origin_x);
                p.y = dpi.guest(pos->dst_y - origin_y);
                free(pos);
                display_send(p);
                outputs.scale(p, dpi);
            }
            return;
        }
        if (type == XCB_PROPERTY_NOTIFY) {
            auto change = reinterpret_cast<xcb_property_notify_event_t*>(e);
            auto it = handles.find(change->window);
            if (it != handles.end() && change->atom == atom("_NET_WM_STATE")) state_changed(windows.at(it->second));
            return;
        }
        xcb_window_t target = 0;
        if (type >= XCB_KEY_PRESS && type <= XCB_LEAVE_NOTIFY)
            target = reinterpret_cast<xcb_key_press_event_t*>(e)->event;
        else if (type == XCB_FOCUS_IN || type == XCB_FOCUS_OUT)
            target = reinterpret_cast<xcb_focus_in_event_t*>(e)->event;
        else if (type == XCB_UNMAP_NOTIFY || type == XCB_DESTROY_NOTIFY)
            target = reinterpret_cast<xcb_unmap_notify_event_t*>(e)->window;
        auto dest = handles.find(target);
        if (dest != handles.end()) {
            auto& w = windows.at(dest->second);
            if (type == XCB_MOTION_NOTIFY || type == XCB_ENTER_NOTIFY) {
                auto& p = w.state;
                auto event = reinterpret_cast<xcb_motion_notify_event_t*>(e);
                auto m = frame_metrics(p.style, p.exstyle, p.render_dpi);
                int edge = m.sizing ? frame_edge(m, p.width, p.height, w.dpi.sample(event->event_x),
                                                 w.dpi.sample(event->event_y)) : 0;
                if (w.cursor_edge != edge) {
                    w.cursor_edge = edge;
                    if (!w.cursor_override) apply_cursor(w);
                }
            }
            if (type == XCB_BUTTON_PRESS && w.unmanaged && !temporary(w.state.role) && !(w.state.exstyle & 0x08000000))
                xcb_set_input_focus(c, XCB_INPUT_FOCUS_PARENT, target, XCB_CURRENT_TIME);
            if (type == XCB_UNMAP_NOTIFY || type == XCB_DESTROY_NOTIFY) drag.hide(target);
            bool outside = drag.out.outside;
            bool accepted = drag.out.accepted;
            auto flags = drag.pointer(target, e, handles);
            if (target == drag.out.origin && !drag.out.released &&
                (outside != drag.out.outside || accepted != drag.out.accepted))
                input.drag_cursor(target, screen, drag.out.outside ? drag.out.accepted : 3);
            bool handled = input.event(e, w.state, origin_x, origin_y, w.dpi, flags);
            if (type == XCB_FOCUS_OUT && !input.captured(target)) drag.lost(target);
            if (handled) return;
        } else if (input.event(e, {}, 0, 0, desktop)) return;
        if (type == XCB_CONFIGURE_NOTIFY || type == XCB_MAP_NOTIFY) {
            auto id = type == XCB_CONFIGURE_NOTIFY ? reinterpret_cast<xcb_configure_notify_event_t*>(e)->window
                                                   : reinterpret_cast<xcb_map_notify_event_t*>(e)->window;
            auto it = handles.find(id);
            if (it == handles.end()) return;
            auto& w = windows.at(it->second);
            // Override-redirect drag geometry is entirely guest-driven. A
            // ConfigureNotify for an earlier move must not reposition it.
            if (w.state.role == WindowRole::DragImage) {
                w.actual_width = w.dpi.host(w.state.width);
                w.actual_height = w.dpi.host(w.state.height);
                return;
            }
            w.configure = true;
            w.mapped |= type == XCB_MAP_NOTIFY;
#ifdef HAVE_XCB_SYNC
            if (type == XCB_CONFIGURE_NOTIFY) w.surface.configured();
#endif
        }
        if (type == XCB_EXPOSE) {
            auto m = reinterpret_cast<xcb_expose_event_t*>(e);
            auto hit = handles.find(m->window);
            if (hit != handles.end()) windows.at(hit->second).expose = true;
        }
        if (type == XCB_CLIENT_MESSAGE) {
            auto m = reinterpret_cast<xcb_client_message_event_t*>(e);
            auto hit = handles.find(m->window);
            if (hit == handles.end() || m->type != atom("WM_PROTOCOLS") || m->format != 32) return;
#ifdef HAVE_XCB_SYNC
            if (extensions.sync && m->data.data32[0] == atom("_NET_WM_SYNC_REQUEST")) {
                windows.at(hit->second).surface.sync_request(m->data.data32[2], m->data.data32[3]);
                return;
            }
#endif
            if (m->data.data32[0] != atom("WM_DELETE_WINDOW")) return;
            DisplayPacket p{};
            p.kind = DisplayPacket::Message;
            p.message = 0x10;
            p.hwnd = hit->second;
            p.projection = windows.at(p.hwnd).state.projection;
            display_send(p);
        }
    }

    int run() {
        while (!xcb_connection_has_error(c)) {
            clipboard.tick();
            int n = 0;
            for (; n < 128; ++n) {
                auto e = xcb_poll_for_event(c);
                if (!e) break;
                event(e);
                free(e);
            }
            // Coalesce configure/expose storms and retire Present only after
            // the latest geometry in this batch is known. Query in parallel:
            // the WM may reparent and may already be several resizes ahead.
            if (n) for (auto& [id, w] : windows) {
                if (w.configure) {
                    auto translate = xcb_translate_coordinates(c, w.xid, screen->root, 0, 0);
                    auto geometry = xcb_get_geometry(c, w.xid);
                    auto pos = xcb_translate_coordinates_reply(c, translate, nullptr);
                    auto size = xcb_get_geometry_reply(c, geometry, nullptr);
                    if (size) {
                        w.actual_width = size->width;
                        w.actual_height = size->height;
                    }
                    if (pos && size) {
                        if (w.mapped) report_x11(w.xid, pos->dst_x, pos->dst_y, size->width, size->height);
                        auto p = w.state;
                        p.kind = DisplayPacket::Configure;
                        p.flags = 1;
                        p.x = w.dpi.guest(pos->dst_x - origin_x);
                        p.y = w.dpi.guest(pos->dst_y - origin_y);
                        p.width = std::max(1, w.dpi.guest(size->width));
                        p.height = std::max(1, w.dpi.guest(size->height));
                        display_send(p);
                    }
                    free(pos);
                    free(size);
                    w.configure = w.mapped = false;
                }
                w.surface.refresh(w.actual_width, w.actual_height, w.expose);
                w.expose = false;
            }
            int timeout = drag.timeout(clipboard.timeout());
            if (!flush_events() || xcb_flush(c) <= 0) break;
            pollfd fds[] = {{xcb_get_file_descriptor(c), POLLIN, 0}, {channel, POLLIN, 0}};
            if (!outgoing.empty()) fds[1].events |= POLLOUT;
            // Reply reads during refresh can leave events in XCB's own queue.
            if (poll(fds, 2, n ? 0 : timeout) < 0 && errno != EINTR) break;
            if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) break;
            if (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) return 0;
            if ((fds[1].revents & POLLIN) && !receive_packet([&](auto& p, int fd) { receive(p, fd); })) return 0;
        }
        return 1;
    }
};
} // namespace
} // namespace nt

int run_x11() {
    int index = 0;
    auto c = xcb_connect(nullptr, &index);
    int status = -1;
    if (!xcb_connection_has_error(c)) {
        auto screen = xcb_setup_roots_iterator(xcb_get_setup(c));
        for (int i = 0; i < index && screen.rem; ++i) xcb_screen_next(&screen);
        if (screen.rem && (screen.data->root_depth == 24 || screen.data->root_depth == 32)) {
            nt::report_x11(0, 0, 0, 0, 0, "connected");
            status = nt::XHost(c, screen.data, index).run();
        }
    }
    xcb_disconnect(c);
    return status;
}
