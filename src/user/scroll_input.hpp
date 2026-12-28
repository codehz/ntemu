#pragma once
#include <algorithm>
#include "csr.hpp"
#include "kernel_client.hpp"
#include "message_internal.hpp"
#include "scroll.hpp"
#include "user_table.hpp"

namespace nt {
namespace {
struct ScrollPress {
    u64 hwnd;
    bool vertical, thumb;
    int grab, last_axis;
    i32 pos;
    ScrollArrow arrow;
    bool pushed;
};
thread_local ScrollPress scroll_press;

enum ScrollCode : u32 {
    line_back, line_forward, page_back, page_forward, thumb_position, thumb_track, end_scroll = 8
};

bool scroll_capture(u64 hwnd) {
    WindowRequest request{WindowOp::Input};
    request.index = 1; // Capture
    request.flags = 1;
    request.window.hwnd = hwnd;
    return !client().window(request).error;
}

bool scroll_mouse(const PostedMessage& m) {
    auto& press = scroll_press;
    if (press.hwnd) {
        auto view = user_view();
        bool captured = view && view->capture == press.hwnd;
        if (!captured || (m.hwnd == press.hwnd && m.message == 0x1f)) { // WM_CANCELMODE
            if (captured) scroll_capture(0);
            if (press.thumb) track_scroll(press.hwnd, press.vertical, press.pos, false);
            if (press.pushed) {
                press.pushed = false;
                auto target = messages::lookup(press.hwnd);
                if (!target.error) paint_scroll_arrow(target.window, press.vertical, press.arrow);
            }
            press = {};
        }
    }
    if (press.hwnd)
        return m.hwnd == press.hwnd && (m.message == 0x200 || m.message == 0x202 ||
                                        m.message == 0xa0 || m.message == 0xa2);
    return (m.message == 0xa1 || m.message == 0xa3) && (m.wparam == 6 || m.wparam == 7);
}

// NC points are screen-relative; captured client points may be negative.
// Shared WND rectangles already include every ancestor's client offset.
int scroll_axis(const PostedMessage& m, bool vertical, const ScrollLayout& bar) {
    const auto& wnd = user_view()->windows[u16(m.hwnd)];
    const int point = i16(vertical ? m.lparam >> 16 : m.lparam);
    const int window = vertical ? wnd.window.top : wnd.window.left;
    const int client = vertical ? wnd.client.top : wnd.client.left;
    const int axis = m.message < 0x200 ? i16(u32(point) - window) : point + i16(u32(client) - window);
    return axis - (vertical ? bar.y : bar.x);
}

ScrollArrow arrow_at(const PostedMessage& m, bool vertical, const ScrollLayout& bar, int axis) {
    int across = scroll_axis(m, !vertical, bar);
    if (across < 0 || across >= bar.thickness || axis < 0 || axis >= bar.length) return ScrollArrow::None;
    if (axis < bar.arrow) return ScrollArrow::Back;
    if (axis >= bar.length - bar.arrow) return ScrollArrow::Forward;
    return ScrollArrow::None;
}

// A negative result consumes the mouse event without calling the guest.
int scroll_request(const WindowInfo& w, const PostedMessage& m, bool vertical) {
    auto& press = scroll_press;
    ScrollLayout bar{};
    bool enabled = !(w.style & 0x08000000) && scroll_layout(w, vertical, bar) && bar.max > bar.min;
    if (!press.hwnd) {
        if (!enabled || !user_view()) return -1;
        int axis = scroll_axis(m, vertical, bar);
        if (axis < 0 || axis >= bar.length || !scroll_capture(w.hwnd)) return -1;
        auto arrow = arrow_at(m, vertical, bar, axis);
        press = {w.hwnd, vertical, false, axis - bar.thumb, axis, bar.pos, arrow, arrow != ScrollArrow::None};
        if (press.pushed) {
            paint_scroll_arrow(w, vertical, arrow);
            return arrow == ScrollArrow::Back ? line_back : line_forward;
        }
        if (axis < bar.thumb) return page_back;
        if (axis >= bar.thumb + bar.size) return page_forward;
        press.thumb = true;
        track_scroll(w.hwnd, vertical, bar.pos, true);
        return thumb_track;
    }

    bool release = m.message == 0x202 || m.message == 0xa2;
    if (release) scroll_capture(0);
    if (!press.thumb) {
        bool pushed = !release && enabled && press.arrow != ScrollArrow::None &&
                      arrow_at(m, vertical, bar, scroll_axis(m, vertical, bar)) == press.arrow;
        if (pushed != press.pushed) {
            press.pushed = pushed;
            paint_scroll_arrow(w, vertical, press.arrow);
        }
        return release ? int(end_scroll) : -1;
    }
    const int travel = bar.length - 2 * bar.arrow - bar.size;
    if (enabled && travel > 0) {
        // Many positions share a pixel. Preserve a stationary grab, but
        // never feed a rounded thumb pixel back into the next movement.
        int axis = scroll_axis(m, vertical, bar);
        int pixel = std::clamp(axis - press.grab - bar.arrow, 0, travel);
        i32 pos = axis == press.last_axis ? press.pos :
            bar.min + ((i64(bar.max) - bar.min) * pixel + travel / 2) / travel;
        press.last_axis = axis;
        if (!release && pos == press.pos) return -1;
        press.pos = pos;
        track_scroll(w.hwnd, vertical, pos, true);
    } else if (!release) return -1;
    return release ? thumb_position : thumb_track;
}
} // namespace

ScrollArrow pressed_arrow(u64 hwnd, bool vertical) {
    const auto& p = scroll_press;
    return p.hwnd == hwnd && p.vertical == vertical && p.pushed ? p.arrow : ScrollArrow::None;
}
} // namespace nt
