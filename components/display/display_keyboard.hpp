#pragma once
#include "keyboard.hpp"
#include <array>
#include <cstdlib>
#include <string>
#include <xkbcommon/xkbcommon-compose.h>
#include <xkbcommon/xkbcommon-keysyms.h>

namespace nt {
class DisplayKeyboard {
    std::array<u32, 768> pressed{};
    xkb_compose_state* compose = nullptr;
    u32 pending = 0;

    static u32 spacing(xkb_keysym_t sym) {
        switch (sym) {
            case XKB_KEY_dead_grave: return '`';
            case XKB_KEY_dead_acute: return 0xb4;
            case XKB_KEY_dead_circumflex: return '^';
            case XKB_KEY_dead_tilde: return '~';
            case XKB_KEY_dead_macron: return 0xaf;
            case XKB_KEY_dead_breve: return 0x2d8;
            case XKB_KEY_dead_abovedot: return 0x2d9;
            case XKB_KEY_dead_diaeresis: return 0xa8;
            case XKB_KEY_dead_abovering: return 0x2da;
            case XKB_KEY_dead_doubleacute: return 0x2dd;
            case XKB_KEY_dead_caron: return 0x2c7;
            case XKB_KEY_dead_cedilla: return 0xb8;
            case XKB_KEY_dead_ogonek: return 0x2db;
            default: return 0;
        }
    }

    static u32 mapping(xkb_state* state, u32 code) {
        auto sym = state ? xkb_state_key_get_one_sym(state, code + 8) : XKB_KEY_NoSymbol;
        bool numeric = (sym >= XKB_KEY_KP_0 && sym <= XKB_KEY_KP_9) ||
                       sym == XKB_KEY_KP_Decimal || sym == XKB_KEY_KP_Separator;
        u32 packed = keyboard::physical(code, numeric);
        u32 vk = packed & 255;
        if (state && vk >= 'A' && vk <= 'Z') {
            const xkb_keysym_t* symbols;
            auto layout = xkb_state_key_get_layout(state, code + 8);
            auto* map = xkb_state_get_keymap(state);
            if (xkb_keymap_key_get_syms_by_level(map, code + 8, layout, 0, &symbols) == 1) {
                auto upper = xkb_keysym_to_upper(symbols[0]);
                if (upper >= 'A' && upper <= 'Z') packed = (packed & ~255u) | upper;
            }
        }
        return packed;
    }

public:
    DisplayKeyboard() = default;
    DisplayKeyboard(const DisplayKeyboard&) = delete;
    DisplayKeyboard& operator=(const DisplayKeyboard&) = delete;
    ~DisplayKeyboard() { xkb_compose_state_unref(compose); }

    void reset() {
        pressed.fill(0);
        pending = 0;
        if (compose) xkb_compose_state_reset(compose);
    }

    void configure(xkb_context* context) {
        reset();
        if (compose || !context) return;
        auto* locale = std::getenv("LC_ALL");
        if (!locale || !*locale) locale = std::getenv("LC_CTYPE");
        if (!locale || !*locale) locale = std::getenv("LANG");
        auto* table = xkb_compose_table_new_from_locale(context, locale && *locale ? locale : "C",
                                                       XKB_COMPOSE_COMPILE_NO_FLAGS);
        if (!table) return;
        compose = xkb_compose_state_new(table, XKB_COMPOSE_STATE_NO_FLAGS);
        xkb_compose_table_unref(table);
    }

    template<class Send>
    void key(xkb_state* state, u32 code, bool down, Send send) {
        if (code >= pressed.size()) return;
        bool held = pressed[code] != 0;
        u32 packed = held ? pressed[code] : mapping(state, code);
        pressed[code] = down ? packed : 0;
        u32 vk = packed & 255;
        auto mod = [state](const char* name) {
            return state && xkb_state_mod_name_is_active(state, name, XKB_STATE_MODS_EFFECTIVE) > 0;
        };
        bool alt = mod(XKB_MOD_NAME_ALT) && !mod(XKB_MOD_NAME_CTRL);
        bool sys = alt || (vk == 18 && !mod(XKB_MOD_NAME_CTRL)) || vk == 0x79;
        u32 lp = 1 | ((packed >> 8) << 16) | (alt ? 1u << 29 : 0) |
                 (down ? (held ? 1u << 30 : 0) : 0xc0000000u);
        auto key_event = [&](u32 text = 0) {
            // Carry XKB's scalar in the private half of the transport lp.
            // TranslateMessage, not key delivery, generates ordinary text.
            if (vk) send((sys ? 0x104 : 0x100) + !down, vk, lp | (u64(text) << 32));
        };
        if (!down || !state) return key_event();
        u32 msg = sys ? 0x106 : 0x102;
        auto emit = [&](u32 ch) {
            if (ch > 0xffff) {
                ch -= 0x10000;
                send(msg, 0xd800 + (ch >> 10), lp);
                ch = 0xdc00 + (ch & 1023);
            }
            send(msg, ch, lp);
        };
        auto sym = xkb_state_key_get_one_sym(state, code + 8);
        if (compose && xkb_compose_state_feed(compose, sym) == XKB_COMPOSE_FEED_ACCEPTED) {
            switch (xkb_compose_state_get_status(compose)) {
                case XKB_COMPOSE_COMPOSING:
                    key_event();
                    if (auto accent = spacing(sym)) {
                        pending = accent;
                        send(msg + 1, accent, lp);
                    }
                    return;
                case XKB_COMPOSE_COMPOSED: {
                    key_event();
                    pending = 0;
                    // Compose rules can produce strings, not just a single keysym.
                    char buf[64];
                    int n = xkb_compose_state_get_utf8(compose, buf, sizeof(buf));
                    std::string large;
                    if (n >= int(sizeof(buf))) {
                        large.resize(n + 1);
                        xkb_compose_state_get_utf8(compose, large.data(), large.size());
                    }
                    const char* text = large.empty() ? buf : large.data();
                    for (int i = 0; i < n;) {
                        u8 lead = text[i++];
                        int count = lead < 128 ? 0 : lead < 224 ? 1 : lead < 240 ? 2 : 3;
                        u32 ch = lead & (127 >> count);
                        while (count-- && i < n) ch = (ch << 6) | (text[i++] & 63);
                        emit(ch);
                    }
                    xkb_compose_state_reset(compose);
                    return;
                }
                case XKB_COMPOSE_CANCELLED:
                    xkb_compose_state_reset(compose);
                    key_event();
                    if (pending && sym != XKB_KEY_Escape && sym != XKB_KEY_BackSpace) emit(pending);
                    pending = 0;
                    if (auto ch = xkb_state_key_get_utf32(state, code + 8); ch && ch != 127) emit(ch);
                    return;
                case XKB_COMPOSE_NOTHING: break;
            }
        }
        // Ctrl-letter commands may be consumed by an accelerator. Only
        // TranslateMessage can tell whether to generate the control code.
        if (vk >= 'A' && vk <= 'Z' && mod(XKB_MOD_NAME_CTRL) && !mod(XKB_MOD_NAME_ALT)) return key_event();
        u32 ch = xkb_state_key_get_utf32(state, code + 8);
        if (vk) key_event(ch == 127 ? 0 : ch);
        else if (ch && ch != 127) emit(ch);
    }
};
} // namespace nt
