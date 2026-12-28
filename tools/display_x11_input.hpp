#pragma once
#include "display_x11_dpi.hpp"
#include "display.hpp"
#include <array>
#include <cstdlib>
#include <xcb/xcb.h>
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
    const XDpi& dpi;
    xkb_context* context = nullptr;
    xkb_state* state = nullptr;
    uint8_t base = 0;
    std::array<u32, 256> pressed{};
    xcb_window_t grabbed = 0;
    u32 extra_buttons = 0;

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
    }

    bool mod(const char* name) const {
        return state && xkb_state_mod_name_is_active(state, name, XKB_STATE_MODS_EFFECTIVE) > 0;
    }

    // evdev key codes 1..83 coincide with PC set-1 make codes. Extended
    // entries pack VK in the low byte and E0/scan in the next nine bits.
    u32 key_code(u32 key) const {
        static constexpr unsigned char vk[] = {
            0, 27, '1','2','3','4','5','6','7','8','9','0',0xbd,0xbb,8,9,
            'Q','W','E','R','T','Y','U','I','O','P',0xdb,0xdd,13,17,
            'A','S','D','F','G','H','J','K','L',0xba,0xde,0xc0,16,0xdc,
            'Z','X','C','V','B','N','M',0xbc,0xbe,0xbf,16,0x6a,18,32,20,
            0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x90,0x91,
            0x67,0x68,0x69,0x6d,0x64,0x65,0x66,0x6b,0x61,0x62,0x63,0x60,0x6e
        };
        if (key < sizeof(vk)) {
            u32 value = vk[key];
            if (state && value >= 'A' && value <= 'Z') {
                auto* map = xkb_state_get_keymap(state);
                const xkb_keysym_t* symbols;
                auto layout = xkb_state_key_get_layout(state, key + 8);
                if (xkb_keymap_key_get_syms_by_level(map, key + 8, layout, 0, &symbols) == 1) {
                    auto sym = xkb_keysym_to_upper(symbols[0]);
                    if (sym >= 'A' && sym <= 'Z') value = sym;
                }
            }
            if (key >= 71 && key <= 83 && !mod(XKB_MOD_NAME_NUM)) {
                static constexpr u32 navigation[] = {36,38,33,0x6d,37,12,39,0x6b,35,40,34,45,46};
                value = navigation[key - 71];
            }
            return value | (key << 8);
        }
        switch (key) {
            case 86: return 0x056e2;
            case 87: return 0x0577a;
            case 88: return 0x0587b;
            case 96: return 0x11c0d;
            case 97: return 0x11d11;
            case 98: return 0x1356f;
            case 99: return 0x1372c;
            case 100: return 0x13812;
            case 102: return 0x14724;
            case 103: return 0x14826;
            case 104: return 0x14921;
            case 105: return 0x14b25;
            case 106: return 0x14d27;
            case 107: return 0x14f23;
            case 108: return 0x15028;
            case 109: return 0x15122;
            case 110: return 0x1522d;
            case 111: return 0x1532e;
            case 119: return 0x04513;
            case 125: return 0x15b5b;
            case 126: return 0x15c5c;
            case 127: return 0x15d5d;
            default: return 0;
        }
    }

    void key(DisplayPacket& p, const xcb_key_press_event_t& e, bool down) {
        // Core events contain the effective modifiers and group before the key transition.
        if (state) xkb_state_update_mask(state, e.state & 255, 0, 0, 0, 0, (e.state >> 13) & 3);
        auto code = e.detail;
        bool held = pressed[code] != 0;
        u32 packed = held ? pressed[code] : key_code(code - 8);
        pressed[code] = down ? packed : 0;
        u32 vk = packed & 255;
        bool alt = (e.state & XCB_MOD_MASK_1) && !(e.state & XCB_MOD_MASK_CONTROL);
        bool sys = alt || vk == 18 || vk == 0x79;
        p.lp = 1 | ((packed >> 8) << 16) | (alt ? 1u << 29 : 0) |
               (down ? (held ? 1u << 30 : 0) : 0xc0000000u);
        if (vk) {
            p.message = (sys ? 0x104 : 0x100) + !down;
            p.wp = vk;
            display_send(p);
        }
        if (!down || !state) return;
        u32 ch = xkb_state_key_get_utf32(state, code);
        if (!ch || ch == 127) return;
        p.message = sys ? 0x106 : 0x102;
        if (ch > 0xffff) {
            ch -= 0x10000;
            p.wp = 0xd800 + (ch >> 10);
            display_send(p);
            ch = 0xdc00 + (ch & 1023);
        }
        p.wp = ch;
        display_send(p);
    }

    template<class Event>
    void pointer(DisplayPacket& p, const Event& e, int type, i32 ox, i32 oy) {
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

    XInput(xcb_connection_t* c, const XDpi& scale) : conn(c), dpi(scale) {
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
        xkb_state_unref(state);
        xkb_context_unref(context);
    }

    void capture(xcb_window_t xid, const DisplayPacket& win, bool enable) {
        if (!enable) {
            if (grabbed && (!xid || grabbed == xid)) {
                xcb_ungrab_pointer(conn, XCB_CURRENT_TIME);
                grabbed = 0;
            }
            return;
        }
        if (xid && grabbed == xid) return;
        auto cookie = xcb_grab_pointer(conn, false, xid, pointer_mask, XCB_GRAB_MODE_ASYNC,
                                       XCB_GRAB_MODE_ASYNC, XCB_NONE, XCB_NONE, XCB_CURRENT_TIME);
        auto* reply = xcb_grab_pointer_reply(conn, cookie, nullptr);
        bool success = reply && reply->status == XCB_GRAB_STATUS_SUCCESS;
        std::free(reply);
        if (success) grabbed = xid;
        else {
            capture(grabbed, win, false);
            lost(win);
        }
    }

    bool event(const xcb_generic_event_t* raw, const DisplayPacket& win, i32 origin_x, i32 origin_y) {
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
        switch (type) {
            case XCB_KEY_PRESS:
            case XCB_KEY_RELEASE:
                key(p, *reinterpret_cast<const xcb_key_press_event_t*>(raw), type == XCB_KEY_PRESS);
                return true;
            case XCB_FOCUS_IN:
            case XCB_FOCUS_OUT: {
                auto& e = *reinterpret_cast<const xcb_focus_in_event_t*>(raw);
                if (e.mode == XCB_NOTIFY_MODE_GRAB || e.mode == XCB_NOTIFY_MODE_UNGRAB ||
                    e.detail == XCB_NOTIFY_DETAIL_INFERIOR) return true;
                if (type == XCB_FOCUS_OUT) {
                    pressed.fill(0);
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
                pointer(p, *reinterpret_cast<const xcb_button_press_event_t*>(raw), type, origin_x, origin_y);
                return true;
            case XCB_MOTION_NOTIFY:
                pointer(p, *reinterpret_cast<const xcb_motion_notify_event_t*>(raw), type, origin_x, origin_y);
                return true;
            case XCB_ENTER_NOTIFY:
            case XCB_LEAVE_NOTIFY: {
                auto& e = *reinterpret_cast<const xcb_enter_notify_event_t*>(raw);
                if (e.mode != XCB_NOTIFY_MODE_GRAB && e.detail != XCB_NOTIFY_DETAIL_INFERIOR)
                    pointer(p, e, type, origin_x, origin_y);
                return true;
            }
            case XCB_UNMAP_NOTIFY:
            case XCB_DESTROY_NOTIFY: {
                auto xid = type == XCB_UNMAP_NOTIFY ? reinterpret_cast<const xcb_unmap_notify_event_t*>(raw)->window
                                                    : reinterpret_cast<const xcb_destroy_notify_event_t*>(raw)->window;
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
