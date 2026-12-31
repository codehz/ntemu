#pragma once
#include <algorithm>
#include <deque>

#include "protocol.hpp"

namespace nt::server {

constexpr u32 input_bits = 7; // QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON
inline u32 input_category(u32 message) {
    if (message >= 0x100 && message <= 0x109) return 1;
    if (message == 0x200) return 2;
    if (message >= 0x201 && message <= 0x20e) return 4;
    return 0;
}

class UserInput {
    std::deque<PostedMessage> messages;
    bool tail_open = false;

    static bool merge(PostedMessage& last, const PostedMessage& next) {
        if (last.message != next.message || last.hwnd != next.hwnd) return false;
        if (next.message == 0x200 && last.wparam == next.wparam) { // WM_MOUSEMOVE
            last = next;
            return true;
        }
        if (next.message != 0x20a && next.message != 0x20e) return false;
        if (last.lparam != next.lparam || u16(last.wparam) != u16(next.wparam)) return false;

        // Preserve fractional detents. Reversals matter at scroll limits, and
        // GET_WHEEL_DELTA_WPARAM reads a signed 16-bit value on both axes.
        int a = i16(last.wparam >> 16), b = i16(next.wparam >> 16);
        if ((a < 0) != (b < 0) || a + b < INT16_MIN || a + b > INT16_MAX) return false;
        last = next;
        last.wparam = (u32(a + b) << 16) | u16(next.wparam);
        return true;
    }

public:
    bool post(const PostedMessage& msg, size_t limit) {
        if (tail_open && merge(messages.back(), msg)) return true;
        if (messages.size() >= limit) return false;
        messages.push_back(msg);
        tail_open = true;
        return true;
    }

    bool take(PostedMessage& msg, const auto& accepts, const auto& remove) {
        auto it = std::find_if(messages.begin(), messages.end(), accepts);
        if (it == messages.end()) return false;
        msg = *it;
        // PM_NOREMOVE freezes the observed message. Removing a filtered tail
        // must not reopen an older message across the intervening input.
        if (it == messages.end() - 1) tail_open = false;
        if (remove()) messages.erase(it);
        return true;
    }

    void destroy(u64 hwnd) {
        if (tail_open && messages.back().hwnd == hwnd) tail_open = false;
        std::erase_if(messages, [hwnd](const auto& m) { return m.hwnd == hwnd; });
    }

    u32 present() const {
        u32 bits = 0;
        for (auto& m : messages) bits |= input_category(m.message);
        return bits;
    }
};
}  // namespace nt::server
