#pragma once
#include <algorithm>
#include <chrono>
#include <cmath>
#include <functional>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include "display.hpp"

namespace nt {

// The host owns the surfaces and drives repeat from its display poll loop.
class DisplayInput {
public:
    std::function<void(wl_pointer*, u32)> cursor;
private:
    using Clock = std::chrono::steady_clock;
    using Ms = std::chrono::milliseconds;
    wl_seat* seat = nullptr;
    wl_pointer* pointer = nullptr;
    wl_keyboard* keyboard = nullptr;
    wl_surface *hover = nullptr, *focus = nullptr;
    u32 global = 0, buttons = 0, serial = 0;
    i32 x = 0, y = 0;
    xkb_context* context = nullptr;
    xkb_state* state = nullptr;
    u32 repeating = 0;
    int rate = 25, delay = 600;
    Clock::time_point next;

    static DisplayInput& self(void* data) { return *static_cast<DisplayInput*>(data); }

    void message(wl_surface* surface, u32 msg, u64 wp = 0, u64 lp = 0) {
        if (!surface) return;
        DisplayPacket packet{};
        u32 scale = 120;
        packet.hwnd = lookup(surface, scale);
        if (!packet.hwnd) return;
        packet.kind = DisplayPacket::Message;
        packet.message = msg;
        packet.wp = wp;
        packet.lp = lp;
        packet.x = x;
        packet.y = y;
        send(packet);
    }

    bool mod(const char* name) const {
        return state && xkb_state_mod_name_is_active(state, name, XKB_STATE_MODS_EFFECTIVE) > 0;
    }

    void mouse(u32 msg, int extra = 0) {
        u32 flags = buttons | (mod(XKB_MOD_NAME_SHIFT) ? 4 : 0) | (mod(XKB_MOD_NAME_CTRL) ? 8 : 0);
        message(hover, msg, flags | (u32(extra) << 16), (x & 0xffff) | (u32(y) << 16));
    }

    void motion(wl_fixed_t sx, wl_fixed_t sy) {
        u32 scale = 120;
        if (!hover || !lookup(hover, scale)) return;
        x = std::floor(wl_fixed_to_double(sx) * scale / 120);
        y = std::floor(wl_fixed_to_double(sy) * scale / 120);
        mouse(0x200);
    }

    void button(u32 code, u32 id, bool down) {
        // Linux BTN_LEFT through BTN_EXTRA: MK_*, WM_*BUTTONDOWN.
        static constexpr u32 masks[] = {1, 2, 16, 32, 64};
        static constexpr u32 messages[] = {0x201, 0x204, 0x207, 0x20b, 0x20b};
        unsigned index = code - 0x110;
        if (!hover || index >= 5) return;
        if (down) buttons |= masks[index];
        else buttons &= ~masks[index];
        if (!index) serial = down ? id : 0;
        mouse(messages[index] + !down, index >= 3 ? int(index - 2) : 0);
    }

    void leave() {
        // An interactive compositor grab can swallow the release event.
        for (unsigned i = 0; i < 5; ++i) {
            if (buttons & (i < 2 ? 1u << i : 4u << i)) button(0x110 + i, 0, false);
        }
        message(hover, 0x2a3); // WM_MOUSELEAVE
        hover = nullptr;
    }

    static inline const wl_pointer_listener pointer_events{
        .enter = [](void* data, wl_pointer* p, u32 id, wl_surface* s, wl_fixed_t sx, wl_fixed_t sy) {
            auto& in = self(data);
            in.hover = s;
            if (in.cursor) in.cursor(p, id);
            in.motion(sx, sy);
        },
        .leave = [](void* data, wl_pointer*, u32, wl_surface*) { self(data).leave(); },
        .motion = [](void* data, wl_pointer*, u32, wl_fixed_t sx, wl_fixed_t sy) { self(data).motion(sx, sy); },
        .button = [](void* data, wl_pointer*, u32 id, u32, u32 code, u32 action) {
            self(data).button(code, id, action == WL_POINTER_BUTTON_STATE_PRESSED);
        },
        .axis = [](void* data, wl_pointer*, u32, u32 axis, wl_fixed_t distance) {
            // Version 4 wheel events use ten logical units per detent.
            int delta = std::lround(wl_fixed_to_double(distance) * 12);
            if (delta) self(data).mouse(axis ? 0x20e : 0x20a, axis ? delta : -delta);
        },
        .frame = nullptr, .axis_source = nullptr, .axis_stop = nullptr, .axis_discrete = nullptr,
#ifdef WL_POINTER_AXIS_VALUE120_SINCE_VERSION
        .axis_value120 = nullptr,
#endif
#ifdef WL_POINTER_AXIS_RELATIVE_DIRECTION_SINCE_VERSION
        .axis_relative_direction = nullptr,
#endif
#ifdef WL_POINTER_WARP_SINCE_VERSION
        .warp = nullptr,
#endif
    };

    void keymap(u32 format, int fd, u32 size) {
        repeating = 0;
        xkb_state_unref(state);
        state = nullptr;
        if (format == WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 && size) {
            void* bytes = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (bytes != MAP_FAILED) {
                if (!context) context = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
                if (context) {
                    auto* map = xkb_keymap_new_from_buffer(context, static_cast<char*>(bytes), size - 1,
                                                          XKB_KEYMAP_FORMAT_TEXT_V1, XKB_KEYMAP_COMPILE_NO_FLAGS);
                    if (map) {
                        state = xkb_state_new(map);
                        xkb_keymap_unref(map);
                    }
                }
                munmap(bytes, size);
            }
        }
        close(fd);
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

    void key(u32 code, bool down, bool held = false) {
        if (!focus) return;
        u32 packed = key_code(code), vk = packed & 255;
        bool alt = mod(XKB_MOD_NAME_ALT) && !mod(XKB_MOD_NAME_CTRL);
        bool sys = alt || vk == 18 || vk == 0x79;
        u32 lp = 1 | ((packed >> 8) << 16) | (alt ? 1u << 29 : 0) |
                 (down ? (held ? 1u << 30 : 0) : 0xc0000000);
        if (vk) message(focus, (sys ? 0x104 : 0x100) + !down, vk, lp);
        if (!down) {
            if (repeating == code) repeating = 0;
            return;
        }
        if (!state) return;
        u32 ch = xkb_state_key_get_utf32(state, code + 8);
        if (ch && ch != 127) {
            if (ch > 0xffff) {
                ch -= 0x10000;
                message(focus, sys ? 0x106 : 0x102, 0xd800 + (ch >> 10), lp);
                ch = 0xdc00 + (ch & 1023);
            }
            message(focus, sys ? 0x106 : 0x102, ch, lp);
        }
        if (!held && rate && xkb_keymap_key_repeats(xkb_state_get_keymap(state), code + 8)) {
            repeating = code;
            next = Clock::now() + Ms(delay);
        }
    }

    void set_focus(wl_surface* s) {
        if (s == focus) return;
        repeating = 0;
        message(focus, 8);
        focus = s;
        message(focus, 7);
    }

    static inline const wl_keyboard_listener keyboard_events{
        .keymap = [](void* data, wl_keyboard*, u32 format, int fd, u32 size) { self(data).keymap(format, fd, size); },
        .enter = [](void* data, wl_keyboard*, u32, wl_surface* s, wl_array*) { self(data).set_focus(s); },
        .leave = [](void* data, wl_keyboard*, u32, wl_surface*) { self(data).set_focus(nullptr); },
        .key = [](void* data, wl_keyboard*, u32, u32, u32 code, u32 action) {
            self(data).key(code, action == WL_KEYBOARD_KEY_STATE_PRESSED, false);
        },
        .modifiers = [](void* data, wl_keyboard*, u32, u32 depressed, u32 latched, u32 locked, u32 group) {
            auto* state = self(data).state;
            if (state) xkb_state_update_mask(state, depressed, latched, locked, 0, 0, group);
        },
        .repeat_info = [](void* data, wl_keyboard*, i32 rate, i32 delay) {
            auto& in = self(data);
            in.rate = std::max(rate, 0);
            in.delay = std::max(delay, 0);
            if (!in.rate) in.repeating = 0;
        },
    };

    void capabilities(u32 caps) {
        if (caps & WL_SEAT_CAPABILITY_POINTER) {
            if (!pointer) {
                pointer = wl_seat_get_pointer(seat);
                wl_pointer_add_listener(pointer, &pointer_events, this);
            }
        } else if (pointer) {
            leave();
            if (wl_pointer_get_version(pointer) >= WL_POINTER_RELEASE_SINCE_VERSION) wl_pointer_release(pointer);
            else wl_pointer_destroy(pointer);
            pointer = nullptr;
        }
        if (caps & WL_SEAT_CAPABILITY_KEYBOARD) {
            if (!keyboard) {
                keyboard = wl_seat_get_keyboard(seat);
                wl_keyboard_add_listener(keyboard, &keyboard_events, this);
            }
        } else if (keyboard) {
            set_focus(nullptr);
            if (wl_keyboard_get_version(keyboard) >= WL_KEYBOARD_RELEASE_SINCE_VERSION) wl_keyboard_release(keyboard);
            else wl_keyboard_destroy(keyboard);
            keyboard = nullptr;
            xkb_state_unref(state);
            state = nullptr;
        }
    }

public:
    std::function<void(const DisplayPacket&)> send;
    std::function<u64(wl_surface*, u32&)> lookup;

    void bind(wl_registry* registry, u32 name, u32 version) {
        if (seat) return;
        static constexpr wl_seat_listener events{
            [](void* data, wl_seat*, u32 caps) { self(data).capabilities(caps); },
            [](void*, wl_seat*, const char*) {}
        };
        global = name;
        seat = static_cast<wl_seat*>(wl_registry_bind(registry, name, &wl_seat_interface, std::min(version, 4u)));
        wl_seat_add_listener(seat, &events, this);
    }

    void remove(u32 name) {
        if (seat && name == global) shutdown();
    }

    void shutdown() {
        capabilities(0);
        if (seat) wl_seat_destroy(seat);
        seat = nullptr;
        xkb_context_unref(context);
        context = nullptr;
    }

    void forget(wl_surface* s) {
        if (s == focus) set_focus(nullptr);
        if (s == hover) leave();
    }

    void drag(xdg_toplevel* top, const DisplayPacket& p) {
        u32 scale = 120;
        if (!seat || !serial || !hover || lookup(hover, scale) != p.hwnd) return;
        if (p.kind == DisplayPacket::Move) xdg_toplevel_move(top, seat, serial);
        else if (p.kind == DisplayPacket::Resize) xdg_toplevel_resize(top, seat, serial, p.wp);
        serial = 0;
    }

    int timeout() const {
        return repeating ? std::max<int>(0, std::chrono::ceil<Ms>(next - Clock::now()).count()) : -1;
    }

    void repeat() {
        auto now = Clock::now();
        if (!repeating || now < next) return;
        next = now + std::chrono::microseconds(std::max(1, 1000000 / rate));
        key(repeating, true, true);
    }
};

}  // namespace nt
