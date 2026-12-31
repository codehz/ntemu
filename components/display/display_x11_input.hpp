#pragma once
#include "display_x11_dpi.hpp"
#include "display.hpp"
#include "display_keyboard.hpp"
#include "display_xim.hpp"
#include <cstdlib>
#include <map>
#include <xcb/xcb.h>
#ifdef HAVE_XCB_CURSOR
#include <xcb/xcb_cursor.h>
#endif
#include <xkbcommon/xkbcommon-x11.h>
// xcb-xkb exposes a protocol field named after a C++ keyword.
#define explicit explicit_field
#include <xcb/xkb.h>
#undef explicit

namespace nt {
class XInput {
    static constexpr u32 pointer_mask = XCB_EVENT_MASK_BUTTON_PRESS | XCB_EVENT_MASK_BUTTON_RELEASE |
        XCB_EVENT_MASK_POINTER_MOTION | XCB_EVENT_MASK_ENTER_WINDOW | XCB_EVENT_MASK_LEAVE_WINDOW;
    xcb_connection_t* conn;
#ifdef HAVE_XIM
    // XWindow stores the XIM spot in host pixels, including across focus changes.
    const XDpi identity{};
#endif
    xkb_context* context = nullptr;
    xkb_state* state = nullptr;
    uint8_t base = 0;
    DisplayKeyboard translation;
    xcb_window_t grabbed = 0;
    u32 extra_buttons = 0;
    xcb_cursor_t cursors[11]{}; // DND effects, then HTLEFT through HTBOTTOMRIGHT
    bool cursors_loaded = false;
    std::map<u32, xcb_cursor_t> app_cursors; // IDC ordinal (0 hides) to host cursor
    bool dragging = false; // OLE DND owns the active grab cursor until restored
    void load_cursors([[maybe_unused]] xcb_screen_t* screen) {
        cursors_loaded = true;
#ifdef HAVE_XCB_CURSOR
        xcb_cursor_context_t* theme = nullptr;
        if (xcb_cursor_context_new(conn, screen, &theme) == 0) {
            static constexpr const char* names[][3] = {
                {"dnd-none", "no-drop", "not-allowed"},
                {"dnd-copy", "copy", "plus"},
                {"dnd-move", "move", "fleur"},
                {"w-resize", "left_side", "ew-resize"}, {"e-resize", "right_side", "ew-resize"},
                {"n-resize", "top_side", "ns-resize"}, {"nw-resize", "top_left_corner", "nwse-resize"},
                {"ne-resize", "top_right_corner", "nesw-resize"}, {"s-resize", "bottom_side", "ns-resize"},
                {"sw-resize", "bottom_left_corner", "nesw-resize"}, {"se-resize", "bottom_right_corner", "nwse-resize"},
            };
            for (unsigned i = 0; i < std::size(names); ++i) {
                for (auto name : names[i]) {
                    cursors[i] = xcb_cursor_load_cursor(theme, name);
                    if (cursors[i]) break;
                }
            }
            xcb_cursor_context_free(theme);
            if (std::all_of(std::begin(cursors), std::end(cursors), [](auto id) { return id != 0; })) return;
        }
#endif
        // Core cursor font: X_cursor, plus, fleur; each mask follows its glyph.
        static constexpr u16 glyphs[] = {0, 90, 52, 70, 96, 138, 134, 136, 16, 12, 14};
        auto font = xcb_generate_id(conn);
        if (auto* error = xcb_request_check(conn, xcb_open_font_checked(conn, font, 6, "cursor"))) {
            std::free(error);
            return;
        }
        for (unsigned i = 0; i < std::size(glyphs); ++i) {
            if (cursors[i]) continue;
            auto id = xcb_generate_id(conn);
            auto request = xcb_create_glyph_cursor_checked(conn, id, font, font, glyphs[i], glyphs[i] + 1,
                                                           0, 0, 0, 65535, 65535, 65535);
            if (auto* error = xcb_request_check(conn, request)) std::free(error);
            else cursors[i] = id;
        }
        xcb_close_font(conn, font);
    }

    xcb_cursor_t glyph_cursor(u16 glyph) {
        auto font = xcb_generate_id(conn);
        if (auto* error = xcb_request_check(conn, xcb_open_font_checked(conn, font, 6, "cursor"))) {
            std::free(error);
            return 0;
        }
        auto id = xcb_generate_id(conn);
        auto request = xcb_create_glyph_cursor_checked(conn, id, font, font, glyph, glyph + 1,
                                                         0, 0, 0, 65535, 65535, 65535);
        xcb_close_font(conn, font);
        if (auto* error = xcb_request_check(conn, request)) { std::free(error); return 0; }
        return id;
    }

    // 1x1 empty source and mask: a cursor the compositor draws as nothing.
    xcb_cursor_t blank_cursor(xcb_screen_t* screen) {
        auto pixmap = xcb_generate_id(conn);
        auto request = xcb_create_pixmap_checked(conn, 1, pixmap, screen->root, 1, 1);
        if (auto* error = xcb_request_check(conn, request)) { std::free(error); return 0; }
        // Pixmaps have undefined initial contents. Clear the mask explicitly.
        auto gc = xcb_generate_id(conn);
        const u32 clear = XCB_GX_CLEAR;
        xcb_create_gc(conn, gc, pixmap, XCB_GC_FUNCTION, &clear);
        const xcb_rectangle_t pixel{0, 0, 1, 1};
        xcb_poly_fill_rectangle(conn, pixmap, gc, 1, &pixel);
        xcb_free_gc(conn, gc);
        auto id = xcb_generate_id(conn);
        auto made = xcb_create_cursor_checked(conn, id, pixmap, pixmap, 0, 0, 0, 65535, 65535, 65535, 0, 0);
        xcb_free_pixmap(conn, pixmap);
        if (auto* error = xcb_request_check(conn, made)) { std::free(error); return 0; }
        return id;
    }

    xcb_cursor_t app_cursor_load(xcb_screen_t* screen, u32 id) {
        if (id == 32512) return XCB_NONE; // Inherit the desktop arrow.
        auto [it, inserted] = app_cursors.try_emplace(id, 0);
        if (!inserted) return it->second;
        xcb_cursor_t cursor = 0;
        if (id == 0) cursor = blank_cursor(screen);
        else {
            auto style = cursor_style(id);
#ifdef HAVE_XCB_CURSOR
            xcb_cursor_context_t* theme = nullptr;
            if (xcb_cursor_context_new(conn, screen, &theme) == 0) {
                cursor = xcb_cursor_load_cursor(theme, style.name);
                if (!cursor) cursor = xcb_cursor_load_cursor(theme, style.alias);
                xcb_cursor_context_free(theme);
            }
#endif
            if (!cursor) cursor = glyph_cursor(style.glyph);
        }
        it->second = cursor;
        return cursor;
    }

    // Window attributes always track the value; the active grab follows only
    // when a DND effect does not own it, so an app cursor never clobbers the
    // OLE icon (the window attribute is picked up when the grab restores).
    void apply_cursor(xcb_window_t xid, xcb_cursor_t id) {
        xcb_change_window_attributes(conn, xid, XCB_CW_CURSOR, &id);
        if (grabbed == xid && !dragging)
            xcb_change_active_pointer_grab(conn, id, XCB_CURRENT_TIME, pointer_mask);
    }

    void reload() {
        int device = xkb_x11_get_core_keyboard_device_id(conn);
        if (device < 0) return;
        auto* map = xkb_x11_keymap_new_from_device(context, conn, device, XKB_KEYMAP_COMPILE_NO_FLAGS);
        if (!map) return;
        auto* next = xkb_x11_state_new_from_device(map, conn, device);
        xkb_keymap_unref(map);
        if (!next) return;
        xkb_state_unref(state);
        state = next;
        translation.configure(context);
    }

    void key(DisplayPacket& p, const xcb_key_press_event_t& e, bool down) {
        // Core events contain the effective modifiers and group before the key transition.
        if (state) xkb_state_update_mask(state, e.state & 255, 0, 0, 0, 0, (e.state >> 13) & 3);
        translation.key(state, e.detail - 8, down, [&](u32 msg, u32 wp, u64 lp) {
            p.message = msg;
            p.wp = wp;
            p.lp = lp;
            display_send(p);
        });
    }

    template<class Event>
    void pointer(DisplayPacket& p, const Event& e, int type, i32 ox, i32 oy, const XDpi& dpi) {
        p.flags |= 1;
        p.x = dpi.sample(e.event_x);
        p.y = dpi.sample(e.event_y);
        p.root_x = dpi.guest(e.root_x - e.event_x - ox) + p.x;
        p.root_y = dpi.guest(e.root_y - e.event_y - oy) + p.y;
        p.lp = (p.x & 0xffff) | (u32(p.y) << 16);
        u32 buttons = extra_buttons | (e.state & XCB_BUTTON_MASK_1 ? 1 : 0) |
            (e.state & XCB_BUTTON_MASK_2 ? 16 : 0) | (e.state & XCB_BUTTON_MASK_3 ? 2 : 0) |
            (e.state & XCB_MOD_MASK_SHIFT ? 4 : 0) | (e.state & XCB_MOD_MASK_CONTROL ? 8 : 0);
        p.message = type == XCB_LEAVE_NOTIFY ? 0x2a3 : 0x200;
        if (type == XCB_BUTTON_PRESS || type == XCB_BUTTON_RELEASE) {
            bool down = type == XCB_BUTTON_PRESS;
            unsigned id = e.detail;
            if (id >= 4 && id <= 7) {
                if (!down) return;
                p.message = id < 6 ? 0x20a : 0x20e;
                p.wp = u32(id == 4 || id == 7 ? 120 : -120) << 16;
            } else {
                if (!id || id > 9) return;
                static constexpr u32 bits[] = {0, 1, 16, 2, 0, 0, 0, 0, 32, 64};
                static constexpr u32 msgs[] = {0, 0x201, 0x207, 0x204, 0, 0, 0, 0, 0x20b, 0x20b};
                buttons = down ? buttons | bits[id] : buttons & ~bits[id];
                p.message = msgs[id] + !down;
                if (id >= 8) {
                    extra_buttons = buttons & 96;
                    p.wp = (id - 7) << 16;
                }
            }
        }
        if (type != XCB_LEAVE_NOTIFY) p.wp |= buttons;
        display_send(p);
    }

    static void lost(const DisplayPacket& win) {
        DisplayPacket p{};
        p.kind = DisplayPacket::CaptureLost;
        p.hwnd = win.hwnd;
        p.projection = win.projection;
        display_send(p);
    }

public:
    static constexpr u32 mask = pointer_mask | XCB_EVENT_MASK_KEY_PRESS | XCB_EVENT_MASK_KEY_RELEASE |
        XCB_EVENT_MASK_FOCUS_CHANGE | XCB_EVENT_MASK_STRUCTURE_NOTIFY;

#ifdef HAVE_XIM
    Xim xim;
#endif
    XInput(xcb_connection_t* c, [[maybe_unused]] int screen) : conn(c)
#ifdef HAVE_XIM
        , xim(c, screen, identity)
#endif
    {
#ifdef HAVE_XIM
        // Returned keys must bypass XIM on the second pass.
        xim.unfiltered = [this](const DisplayPacket& win, const xcb_key_press_event_t& e) {
            DisplayPacket p{};
            p.kind = DisplayPacket::Message;
            p.hwnd = win.hwnd;
            p.projection = win.projection;
            key(p, e, (e.response_type & 127) == XCB_KEY_PRESS);
        };
#endif
        if (!xkb_x11_setup_xkb_extension(c, XKB_X11_MIN_MAJOR_XKB_VERSION, XKB_X11_MIN_MINOR_XKB_VERSION,
                                         XKB_X11_SETUP_XKB_EXTENSION_NO_FLAGS, nullptr, nullptr, &base, nullptr)) return;
        context = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
        if (!context) return;
        constexpr auto core = XCB_XKB_ID_USE_CORE_KBD;
        constexpr auto repeat = XCB_XKB_PER_CLIENT_FLAG_DETECTABLE_AUTO_REPEAT;
        auto cookie = xcb_xkb_per_client_flags(c, core, repeat, repeat, 0, 0, 0);
        std::free(xcb_xkb_per_client_flags_reply(c, cookie, nullptr));
        constexpr auto changes = XCB_XKB_EVENT_TYPE_NEW_KEYBOARD_NOTIFY | XCB_XKB_EVENT_TYPE_MAP_NOTIFY;
        xcb_xkb_select_events(c, core, changes, 0, changes, 0xff, 0xff, nullptr);
        reload();
    }
    XInput(const XInput&) = delete;
    XInput& operator=(const XInput&) = delete;
    ~XInput() {
        for (auto cursor : cursors) if (cursor) xcb_free_cursor(conn, cursor);
        for (auto& [id, cursor] : app_cursors) if (cursor) xcb_free_cursor(conn, cursor);
        xkb_state_unref(state);
        xkb_context_unref(context);
    }

    void frame_cursor(xcb_window_t xid, xcb_screen_t* screen, int edge, u32 app_id, xcb_cursor_t bitmap) {
        if (edge && !cursors_loaded) load_cursors(screen);
        xcb_cursor_t id = edge ? cursors[3 + edge - 10] : bitmap ? bitmap : app_cursor_load(screen, app_id);
        apply_cursor(xid, id);
    }

    void drag_cursor(xcb_window_t xid, xcb_screen_t* screen, u64 effect) {
        if (!grabbed || grabbed != xid) return;
        dragging = effect < 3;
        if (effect < 3 && !cursors_loaded) load_cursors(screen);
        // None restores normal cursor selection without changing the window cursor.
        xcb_cursor_t cursor = effect < 3 ? cursors[effect] : 0;
        xcb_change_active_pointer_grab(conn, cursor, XCB_CURRENT_TIME, pointer_mask);
    }

    void ungrab() {
        xcb_ungrab_pointer(conn, XCB_CURRENT_TIME);
        grabbed = 0;
        dragging = false;
    }

    void capture(xcb_window_t xid, const DisplayPacket& win, bool enable) {
        if (!enable) {
            if (grabbed && (!xid || grabbed == xid)) ungrab();
            return;
        }
        if (xid && grabbed == xid) return;
        // During menu tracking keep the real guest surface under the pointer.
        // Events outside our windows still go to the grabbed popup.
        auto cookie = xcb_grab_pointer(conn, win.role == WindowRole::Menu, xid, pointer_mask, XCB_GRAB_MODE_ASYNC,
                                       XCB_GRAB_MODE_ASYNC, XCB_NONE, XCB_NONE, XCB_CURRENT_TIME);
        auto* reply = xcb_grab_pointer_reply(conn, cookie, nullptr);
        bool success = reply && reply->status == XCB_GRAB_STATUS_SUCCESS;
        std::free(reply);
        if (success) { grabbed = xid; dragging = false; }
        else {
            capture(grabbed, win, false);
            lost(win);
        }
    }

    bool captured(xcb_window_t xid) const { return grabbed == xid; }

    bool event(const xcb_generic_event_t* raw, const DisplayPacket& win, i32 origin_x, i32 origin_y,
               const XDpi& dpi, u32 flags = 0) {
        int type = raw->response_type & 127;
        if (context && type == base) {
            reload();
            return true;
        }
        if (!win.hwnd) return false;
        DisplayPacket p{};
        p.kind = DisplayPacket::Message;
        p.hwnd = win.hwnd;
        p.projection = win.projection;
        p.flags = flags;
        switch (type) {
            case XCB_KEY_PRESS:
            case XCB_KEY_RELEASE: {
                auto& e = *reinterpret_cast<const xcb_key_press_event_t*>(raw);
#ifdef HAVE_XIM
                if (xim.forward(e, type == XCB_KEY_PRESS)) return true;
#endif
                key(p, e, type == XCB_KEY_PRESS);
                return true;
            }
            case XCB_FOCUS_IN:
            case XCB_FOCUS_OUT: {
                auto& e = *reinterpret_cast<const xcb_focus_in_event_t*>(raw);
                if (e.mode == XCB_NOTIFY_MODE_GRAB || e.mode == XCB_NOTIFY_MODE_UNGRAB ||
                    e.detail == XCB_NOTIFY_DETAIL_INFERIOR) return true;
#ifdef HAVE_XIM
                if (type == XCB_FOCUS_IN) xim.enter(e.event, win);
                else xim.leave(e.event);
#endif
                if (type == XCB_FOCUS_OUT) {
                    translation.reset();
                    extra_buttons = 0;
                    if (grabbed == e.event) {
                        capture(e.event, win, false);
                        lost(win);
                    }
                }
                p.message = type == XCB_FOCUS_IN ? 7 : 8;
                display_send(p);
                return true;
            }
            case XCB_BUTTON_PRESS:
            case XCB_BUTTON_RELEASE:
                pointer(p, *reinterpret_cast<const xcb_button_press_event_t*>(raw), type, origin_x, origin_y, dpi);
                return true;
            case XCB_MOTION_NOTIFY:
                pointer(p, *reinterpret_cast<const xcb_motion_notify_event_t*>(raw), type, origin_x, origin_y, dpi);
                return true;
            case XCB_ENTER_NOTIFY:
            case XCB_LEAVE_NOTIFY: {
                auto& e = *reinterpret_cast<const xcb_enter_notify_event_t*>(raw);
                if (e.mode != XCB_NOTIFY_MODE_GRAB && e.detail != XCB_NOTIFY_DETAIL_INFERIOR)
                    pointer(p, e, type, origin_x, origin_y, dpi);
                return true;
            }
            case XCB_UNMAP_NOTIFY:
            case XCB_DESTROY_NOTIFY: {
                auto xid = type == XCB_UNMAP_NOTIFY ? reinterpret_cast<const xcb_unmap_notify_event_t*>(raw)->window
                                                    : reinterpret_cast<const xcb_destroy_notify_event_t*>(raw)->window;
#ifdef HAVE_XIM
                xim.leave(xid);
#endif
                if (grabbed == xid) {
                    grabbed = 0; // X automatically releases a grab on an unviewable window.
                    extra_buttons = 0;
                    lost(win);
                }
                return false; // The host still needs the lifecycle notification.
            }
            default: return false;
        }
    }
};
}  // namespace nt
