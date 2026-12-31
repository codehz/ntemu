#pragma once
#include <algorithm>
#include <chrono>
#include <cmath>
#include <functional>
#include <optional>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include "display.hpp"
#include "display_keyboard.hpp"
#include "display_wayland_cursor.hpp"

namespace nt {

// The host owns the surfaces and drives repeat from its display poll loop.
class DisplayInput {
public:
    WaylandCursor cursor;
    std::function<void(wl_pointer*, u32, u64, int, int)> update_cursor;
    wl_seat* current_seat() const { return seat; }
    std::optional<u32> selection_serial;
    wl_surface* drag_origin{};
    wl_surface* drag_target{};
    u32 enter_serial{};
    wl_surface* hovered_surface() const { return hover; }
    // Re-apply the cursor for the current hover without sending a mouse
    // message. Used when a Cursor packet arrives for the hovered window.
    void refresh_cursor() {
        if (drag_origin || !hover || !pointer || !update_cursor) return;
        u32 dpi;
        auto hwnd = lookup(hover, dpi);
        if (!hwnd) return;
        x = std::floor(wl_fixed_to_double(surface_x) * dpi / 96);
        y = std::floor(wl_fixed_to_double(surface_y) * dpi / 96);
        update_cursor(pointer, enter_serial, hwnd, x, y);
    }
private:
    using Clock = std::chrono::steady_clock;
    using Ms = std::chrono::milliseconds;
    wl_seat* seat = nullptr;
    wl_pointer* pointer = nullptr;
    wl_keyboard* keyboard = nullptr;
    wl_surface *hover = nullptr, *focus = nullptr;
    u32 global = 0, buttons = 0, serial = 0;
    i32 x = 0, y = 0;
    wl_fixed_t surface_x = 0, surface_y = 0;
    xkb_context* context = nullptr;
    xkb_state* state = nullptr;
    DisplayKeyboard translation;
    u32 repeating = 0;
    int rate = 25, delay = 600;
    Clock::time_point next;

    static DisplayInput& self(void* data) { return *static_cast<DisplayInput*>(data); }

    void message(wl_surface* surface, u32 msg, u64 wp = 0, u64 lp = 0) {
        if (!surface) return;
        DisplayPacket packet{};
        u32 dpi;
        packet.hwnd = lookup(surface, dpi);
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
        // A stationary pointer can span a density transition without motion.
        u32 dpi;
        if (!hover) return;
        auto hwnd = lookup(hover, dpi);
        if (!hwnd) return;
        x = std::floor(wl_fixed_to_double(surface_x) * dpi / 96);
        y = std::floor(wl_fixed_to_double(surface_y) * dpi / 96);
        if (msg == 0x200 && update_cursor) update_cursor(pointer, enter_serial, hwnd, x, y);
        u32 flags = buttons | (mod(XKB_MOD_NAME_SHIFT) ? 4 : 0) | (mod(XKB_MOD_NAME_CTRL) ? 8 : 0);
        message(hover, msg, flags | (u32(extra) << 16), (x & 0xffff) | (u32(y) << 16));
    }

    void motion(wl_fixed_t sx, wl_fixed_t sy) {
        surface_x = sx;
        surface_y = sy;
        if (!drag_origin) mouse(0x200);
    }

    void button(u32 code, u32 id, bool down) {
        // Linux BTN_LEFT through BTN_EXTRA: MK_*, WM_*BUTTONDOWN.
        static constexpr u32 masks[] = {1, 2, 16, 32, 64};
        static constexpr u32 messages[] = {0x201, 0x204, 0x207, 0x20b, 0x20b};
        unsigned index = code - 0x110;
        if (!hover || index >= 5) return;
        if (!index && (drag_origin || (!down && !(buttons & 1)))) return;
        if (down) buttons |= masks[index];
        else buttons &= ~masks[index];
        if (!index) serial = down ? id : 0;
        mouse(messages[index] + !down, index >= 3 ? int(index - 2) : 0);
    }

    void leave() {
        cursor.invalidate();
        if (drag_origin) {
            hover = nullptr;
            return;
        }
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
            in.enter_serial = id;
            in.hover = s;
            in.motion(sx, sy);
        },
        .leave = [](void* data, wl_pointer*, u32, wl_surface*) { self(data).leave(); },
        .motion = [](void* data, wl_pointer*, u32, wl_fixed_t sx, wl_fixed_t sy) { self(data).motion(sx, sy); },
        .button = [](void* data, wl_pointer*, u32 id, u32, u32 code, u32 action) {
            if (self(data).focus) self(data).selection_serial = id;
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
        translation.reset();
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
                        translation.configure(context);
                        xkb_keymap_unref(map);
                    }
                }
                munmap(bytes, size);
            }
        }
        close(fd);
    }

    void key(u32 code, bool down, bool held = false) {
        if (!focus) return;
        translation.key(state, code, down, [this](u32 msg, u32 wp, u64 lp) { message(focus, msg, wp, lp); });
        if (!down) {
            if (repeating == code) repeating = 0;
            return;
        }
        if (!state) return;
        if (!held && rate && xkb_keymap_key_repeats(xkb_state_get_keymap(state), code + 8)) {
            repeating = code;
            next = Clock::now() + Ms(delay);
        }
    }

    void set_focus(wl_surface* s) {
        if (s == focus) return;
        repeating = 0;
        translation.reset();
        message(focus, 8);
        focus = s;
        selection_serial.reset();
        message(focus, 7);
    }

    static inline const wl_keyboard_listener keyboard_events{
        .keymap = [](void* data, wl_keyboard*, u32 format, int fd, u32 size) { self(data).keymap(format, fd, size); },
        .enter = [](void* data, wl_keyboard*, u32 id, wl_surface* s, wl_array*) {
            self(data).set_focus(s);
            if (s) self(data).selection_serial = id;
        },
        .leave = [](void* data, wl_keyboard*, u32, wl_surface*) { self(data).set_focus(nullptr); },
        .key = [](void* data, wl_keyboard*, u32 id, u32, u32 code, u32 action) {
            if (self(data).focus) self(data).selection_serial = id;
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
            cursor.release_pointer();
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
    u32 begin_drag(wl_surface* origin) {
        if (!serial || hover != origin || !(buttons & 1)) return 0;
        drag_origin = origin;
        cursor.invalidate();
        if (pointer) wl_pointer_set_cursor(pointer, enter_serial, nullptr, 0, 0);
        return serial;
    }

    void drag_event(wl_surface* target, wl_fixed_t sx, wl_fixed_t sy, bool end = false) {
        if (!drag_origin) return;
        drag_target = target;
        u32 dpi;
        DisplayPacket p{};
        p.hwnd = lookup(target ? target : drag_origin, dpi);
        if (!p.hwnd) return;
        p.kind = DisplayPacket::Message;
        p.flags = DisplayPacket::DragSurface | (target ? 0 : DisplayPacket::DragOutside);
        p.message = end ? 0x202 : 0x200;
        p.wp = (end ? 0 : 1) | (mod(XKB_MOD_NAME_SHIFT) ? 4 : 0) | (mod(XKB_MOD_NAME_CTRL) ? 8 : 0);
        p.x = std::floor(wl_fixed_to_double(sx) * dpi / 96);
        p.y = std::floor(wl_fixed_to_double(sy) * dpi / 96);
        send(p);
        if (end) end_drag();
    }

    void end_drag() {
        if (!drag_origin) return;
        drag_origin = drag_target = nullptr;
        buttons &= ~1u;
        serial = 0;
        if (hover && pointer) mouse(0x200);
    }

    void commit(wl_surface* surface, u32 unit) {
        if (surface == focus) message(surface, 0x102, unit, 1);
    }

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
        if (s == drag_origin) end_drag();
        if (s == drag_target) drag_event(nullptr, 0, 0);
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

    void animate_cursor(wl_compositor* compositor) {
        if (hover && pointer && !drag_origin) cursor.animate(pointer, enter_serial, compositor);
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
