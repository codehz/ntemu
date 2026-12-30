#pragma once
#include "display_text.hpp"
#include "text-input-unstable-v3.h"
#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <utility>

namespace nt {
class DisplayTextInput {
    zwp_text_input_manager_v3* manager{};
    zwp_text_input_v3* input{};
    wl_seat* seat{};
    wl_surface* focus{};
    std::map<wl_surface*, WindowRect> positions;
    std::u16string pending;

    static DisplayTextInput& self(void* data) { return *static_cast<DisplayTextInput*>(data); }

    void rectangle(WindowRect r) {
        auto extent = [](i32 start, i32 end) {
            return static_cast<i32>(std::clamp<int64_t>(int64_t(end) - start, 1, INT32_MAX));
        };
        zwp_text_input_v3_set_cursor_rectangle(input, r.left, r.top,
            extent(r.left, r.right), extent(r.top, r.bottom));
    }

    void enter(wl_surface* surface) {
        pending.clear();
        focus = surface;
        if (!focus) return;
        zwp_text_input_v3_enable(input);
        zwp_text_input_v3_set_content_type(input, ZWP_TEXT_INPUT_V3_CONTENT_HINT_NONE,
            ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NORMAL);
        auto it = positions.find(focus);
        if (it != positions.end()) rectangle(it->second);
        zwp_text_input_v3_commit(input);
    }

    void leave() {
        focus = nullptr;
        pending.clear();
    }

    void append(const char* text) {
        if (!focus || !text || !*text) return;
        std::u16string value;
        if (convert_text("UTF-16LE", "UTF-8", text, std::strlen(text), value)) pending += value;
    }

    void done() {
        // Even a serial predating a caret update carries valid committed text.
        auto text = std::exchange(pending, {});
        auto* target = focus;
        for (char16_t unit : text) {
            if (!target || focus != target || !send) break;
            send(target, unit);
        }
    }

    void connect() {
        if (!manager || !seat || input) return;
        // Bind version 1 even on v2 compositors; no action or preedit UI support.
        static constexpr auto events = [] {
            zwp_text_input_v3_listener e{};
            e.enter = [](void* data, zwp_text_input_v3*, wl_surface* s) { self(data).enter(s); };
            e.leave = [](void* data, zwp_text_input_v3*, wl_surface* s) {
                if (self(data).focus == s) self(data).leave();
            };
            e.preedit_string = [](void*, zwp_text_input_v3*, const char*, i32, i32) {};
            e.commit_string = [](void* data, zwp_text_input_v3*, const char* s) { self(data).append(s); };
            e.delete_surrounding_text = [](void*, zwp_text_input_v3*, u32, u32) {};
            e.done = [](void* data, zwp_text_input_v3*, u32) { self(data).done(); };
            return e;
        }();
        input = zwp_text_input_manager_v3_get_text_input(manager, seat);
        if (input) zwp_text_input_v3_add_listener(input, &events, this);
    }

public:
    std::function<void(wl_surface*, u32)> send;

    DisplayTextInput() = default;
    DisplayTextInput(const DisplayTextInput&) = delete;
    DisplayTextInput& operator=(const DisplayTextInput&) = delete;
    ~DisplayTextInput() { shutdown(); }

    void bind(wl_registry* registry, u32 id, const char* type) {
        if (manager || std::strcmp(type, zwp_text_input_manager_v3_interface.name)) return;
        manager = static_cast<zwp_text_input_manager_v3*>(
            wl_registry_bind(registry, id, &zwp_text_input_manager_v3_interface, 1));
        connect();
    }

    void attach(wl_seat* next) {
        if (seat == next) return;
        leave();
        if (input) zwp_text_input_v3_destroy(input);
        input = nullptr;
        seat = next;
        connect();
    }

    void shutdown() {
        attach(nullptr);
        if (manager) zwp_text_input_manager_v3_destroy(manager);
        manager = nullptr;
        positions.clear();
    }

    void forget(wl_surface* surface) {
        positions.erase(surface);
        if (!surface || surface != focus) return;
        zwp_text_input_v3_disable(input);
        zwp_text_input_v3_commit(input);
        leave();
    }

    // Surface-local logical coordinates, including when focus has not arrived yet.
    void caret(wl_surface* surface, WindowRect r) {
        if (!surface) return;
        auto [it, inserted] = positions.try_emplace(surface, r);
        auto& old = it->second;
        if (!inserted && old.left == r.left && old.top == r.top &&
            old.right == r.right && old.bottom == r.bottom) return;
        old = r;
        if (surface != focus) return;
        rectangle(r);
        zwp_text_input_v3_commit(input);
    }
};
} // namespace nt
