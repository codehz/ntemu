#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include <algorithm>
#include <unordered_map>
#include <vector>
#include "callback.hpp"
#include "gdi/gdi.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "window_call.hpp"
#include "window.hpp"
#include "frame_geometry.hpp"
#include "message_internal.hpp"
#include "position.hpp"
#include "scroll.hpp"

namespace nt {
namespace {
NTSYS(NtUserGetComboBoxInfo) {
    struct Info {
        u32 size;
        UserWindow::Rect item, button;
        u32 state;
        u64 combo, edit, list;
    };
    static_assert(sizeof(Info) == 64);
    auto& vm = AddressSpace::get();
    auto shared = user_view();
    if (!shared || !vm.writable(c.arg(1), sizeof(Info)) || *gp<u32>(c.arg(1)) != sizeof(Info)) return 0;
    const u64 hwnd = c.arg(0);
    const auto& w = shared->windows[u16(hwnd)];
    if (!hwnd || w.handle != hwnd || w.tid != t_self->tid || w.pid != process().pid) return 0;
    if (w.fnid != 0x2a2) {
        // COMCTL32 v6 and custom controls own their extra bytes. Ask their
        // current WndProc instead of interpreting them as USER32 state.
        // Keep the guard through NtCallbackReturn: a forwarded query can
        // reenter GetComboBoxInfo, including indirectly via another HWND.
        static thread_local std::vector<u64> pending;
        if (std::find(pending.begin(), pending.end(), hwnd) != pending.end()) return 0;
        WindowRequest request{WindowOp::Lookup};
        request.window.hwnd = hwnd;
        auto reply = client().window(request);
        if (reply.error || reply.window.hwnd != hwnd) return 0;
        constexpr u32 cb_getcomboboxinfo = 0x0164;
        pending.push_back(hwnd);
        return call_window_proc(c, reply.window, cb_getcomboboxinfo, 0, c.arg(1),
            [](Call&, u64 result) -> u64 {
                pending.pop_back();
                return result != 0;
            });
    }
    if (w.extra < window_extra_size(sizeof(u64)) || !vm.readable(w.client_extra, sizeof(u64))) return 0;
    // Win11 USER32's COMBOBOX structure contains two client rectangles
    // and mapped tagWND pointers for the edit and dropdown list.
    auto state = *gp<u64>(w.client_extra);
    if (!vm.readable(state, 0x54)) return 0;
    auto handle = [&](u64 ptr) -> u64 {
        auto first = reinterpret_cast<u64>(shared->windows);
        if (ptr - first >= sizeof(shared->windows) || (ptr - first) % sizeof(UserWindow)) return 0;
        return gp<UserWindow>(ptr)->handle;
    };
    auto flags = *gp<u32>(state + 0x50);
    *gp<Info>(c.arg(1)) = {sizeof(Info), *gp<UserWindow::Rect>(state + 0x10),
        *gp<UserWindow::Rect>(state + 0x20), (w.style & 3) == 1 ? 0x8000u : (flags & 0x10) ? 8u : 0u,
        w.handle, handle(*gp<u64>(state + 0x40)), handle(*gp<u64>(state + 0x48))};
    return 1;
}

struct ScrollInfo {
    u32 size, mask;
    i32 min, max;
    u32 page;
    i32 pos, track;
};
// SB_HORZ/SB_VERT are window state. SB_CTL instead goes through the
// built-in USER32 ScrollBar procedure (SBM_SETSCROLLINFO / GETSCROLLINFO).
struct WindowBar {
    i32 min = 0, max = 100, pos = 0;
    u32 page = 0;
    u32 disabled = 0; // ESB_DISABLE_* for this axis
    i32 last() const { return i64(max) - std::max(1u, page) + 1; }
    bool dirty = true;
    bool operator==(const WindowBar&) const = default;
};
thread_local std::unordered_map<u64, WindowBar> bars;

bool publish_bar(u64 hwnd, u32 axis, const WindowBar& bar) {
    WindowRequest publish{WindowOp::SetScroll};
    publish.window.hwnd = hwnd;
    publish.index = axis;
    publish.window.x = bar.min;
    publish.window.y = bar.max;
    publish.value = bar.page | (u64(u32(bar.pos)) << 32);
    publish.flags = bar.disabled;
    return !client().window(publish).error;
}

struct ScrollBarInfo {
    u32 size;
    UserWindow::Rect rect;
    i32 button, thumb_top, thumb_bottom, reserved;
    u32 state[6]; // bar, arrow, page, thumb, page, arrow
};
static_assert(sizeof(ScrollBarInfo) == 60 && offsetof(ScrollBarInfo, state) == 36);

// Win11 win32kfull uses the classic layout even when COMCTL32 draws a
// larger themed thumb. Only the screen rectangle is DPI-virtualized.
void scroll_geometry(ScrollBarInfo& info, const UserWindow& w, bool vertical, UserScroll::Axis axis) {
    auto r = w.client;
    int side = frame_px(scroll_thickness, w.dpi);
    if (vertical) {
        bool left = bool(w.exstyle & 0x4000) != bool(w.exstyle & 0x400000); // LEFTSCROLLBAR, LAYOUTRTL
        r.left = left ? i32(u32(r.left) - side) : r.right;
        r.right = i32(u32(r.left) + side);
    } else {
        r.top = r.bottom;
        r.bottom = i32(u32(r.bottom) + side);
    }
    info.rect = monitor_bounds(r, w.dpi, placement_dpi(w));
    int length = vertical ? i32(u32(r.bottom) - r.top) : i32(u32(r.right) - r.left);
    info.button = std::min(side, length / 2);
    int track = length - 2 * info.button;
    i64 count = i64(axis.max) - axis.min + 1;
    i64 travel = count - std::max(1u, axis.page);
    // MulDiv rounds to nearest, including negative travel on short bars.
    auto rounded = [](i64 n, i64 d) { return int((n + (n < 0 ? -d : d) / 2) / d); };
    int thumb = side;
    if (axis.page && count > 0)
        thumb = std::max(side / 2, rounded(i64(track) * axis.page, count));
    int offset = travel > 0 ? rounded((i64(axis.pos) - axis.min) * (track - thumb), travel) : -1;
    info.thumb_top = info.button + offset;
    info.thumb_bottom = info.thumb_top + thumb;
    if (!offset) info.state[2] |= 0x8000; // STATE_SYSTEM_INVISIBLE
    if (info.thumb_bottom == length - info.button) info.state[4] |= 0x8000;
}

NTSYS(NtUserGetScrollBarInfo) {
    const u64 hwnd = c.arg(0), ptr = c.arg(2);
    const i32 id = c.arg32(1);
    auto view = user_view();
    if (!view || !hwnd) return messages::fail(1400);
    const auto& w = view->windows[u16(hwnd)];
    if (w.handle != hwnd) return messages::fail(1400);
    // OBJID_CLIENT is handled in USER32 (including SBM_GETSCROLLBARINFO).
    if (id == -4) return 0;
    auto& vm = AddressSpace::get();
    if ((ptr & 3) || !vm.writable(ptr, sizeof(ScrollBarInfo))) return messages::fail(998);
    if (*gp<u32>(ptr) != sizeof(ScrollBarInfo) || (id != -5 && id != -6)) return messages::fail(87);

    // Accessibility clients need other threads' and processes' positions,
    // not the calling thread's mutable SetScrollInfo cache.
    const bool vertical = id == -5;
    ScrollBarInfo info{};
    info.size = sizeof(info);
    if (!(w.style & (vertical ? vertical_scroll : horizontal_scroll))) {
        info.state[0] = 0x8000; // STATE_SYSTEM_INVISIBLE
    } else {
        const auto& scroll = view->scrolls[u16(hwnd)];
        u32 disabled = (scroll.flags >> (2 * vertical)) & 3;
        if (disabled & 1) info.state[1] = info.state[2] = 1;
        if (disabled & 2) info.state[4] = info.state[5] = 1;
        if (disabled == 3) info.state[0] = 1; // STATE_SYSTEM_UNAVAILABLE
        u32 pressed = w.state2 >> 16;
        if ((pressed & 0x10) && (!vertical || (pressed & 0x20))) {
            if (pressed & 1) info.state[1] |= 8;
            if (pressed & 2) info.state[2] |= 8;
            if (pressed & 4) info.state[4] |= 8;
            if (pressed & 8) info.state[5] |= 8;
        }
        if (w.state & (vertical ? 2 : 4)) scroll_geometry(info, w, vertical, scroll.axes[vertical]);
        else info.state[0] |= 0x10000; // STATE_SYSTEM_OFFSCREEN
    }
    *gp<ScrollBarInfo>(ptr) = info;
    return 1;
}

// Win11 x64 USER32 publishes its modal tracking record through TEB+0x918.
// The full position survives capture release through SB_THUMBPOSITION.
u64 scroll_tracking() { return *gp<u64>(t_self->teb + teb::TrackingStorage); }
thread_local u64 tracking_window;
struct ScrollTracking {
    u32 flags, pad;
    u64 window;
    u8 reserved[0x20];
    u64 handler;
    u32 command;
    u8 reserved3c[0x14];
    i32 committed, pending;
};
static_assert(offsetof(ScrollTracking, pending) == 0x54);

const ScrollTracking* active_track(u64 hwnd) {
    auto view = user_view();
    auto tracking = scroll_tracking();
    if (!view || tracking_window != hwnd || !tracking ||
        !AddressSpace::get().readable(tracking, sizeof(ScrollTracking))) return nullptr;
    auto state = gp<ScrollTracking>(tracking);
    return state->window == reinterpret_cast<u64>(&view->windows[u16(hwnd)]) && !(state->flags & 4)
        ? state : nullptr;
}

// Win11 x64 COMCTL32 keeps a copy of both axes after the tracking record
// in ThemePropScrollBarCtl. Its thumb loop sends SB_THUMBTRACK *before*
// committing pending and draws the new thumb itself after the reply.
struct ThemeScroll {
    u64 vtable, hwnd;
    ScrollTracking track;
    u64 reserved68, layout;
    UserScroll scroll;
};
static_assert(offsetof(ThemeScroll, scroll) == 0x78);

void acknowledge_thumb(u64 hwnd, u32 axis, const WindowBar& previous, i32 pos) {
    auto view = user_view();
    if (tracking_window || !view || view->capture != hwnd || !view->windows[u16(hwnd)].theme_data) return;
    WindowRequest prop{WindowOp::GetProp};
    prop.window.hwnd = hwnd;
    prop.name = u"ThemePropScrollBarCtl";
    auto address = client().window(prop).value;
    auto& vm = AddressSpace::get();
    if (!address || address % alignof(ThemeScroll) || !vm.writable(address, sizeof(ThemeScroll))) return;
    auto& theme = *gp<ThemeScroll>(address);
    const auto& track = theme.track;
    if (theme.hwnd != hwnd || track.window != hwnd || track.command != 4 ||
        (track.flags & 6) != axis * 2 || track.pending != pos || track.committed != previous.pos) return;
    auto& copy = theme.scroll.axes[axis];
    if (copy.min != previous.min || copy.max != previous.max || copy.page != previous.page ||
        copy.pos != previous.pos) return;
    auto image = vm.section_at(theme.vtable);
    if (!image || !image->image || vm.section_at(track.handler) != image ||
        !upcase(image->nt_path).ends_with(u"\\COMCTL32.DLL")) return;
    // Let UxTheme's following CCSetScrollInfo see the accepted position.
    // Otherwise it clears and restores WS_*SCROLL for every move, causing
    // WM_STYLECHANGED to remeasure whole controls (including offscreen rows).
    // Do not touch the tracking record, ranges, or the other axis.
    copy.pos = pos;
}

// Win11 x64 KernelCallbackTable[137]: draw one window scrollbar. Keep
// the window DC alive across guest syscalls, but never hold the GDI lock.
struct DrawScrollPacket {
    u64 hwnd, dc;
    u32 vertical, pad;
};
static_assert(sizeof(DrawScrollPacket) == 24);

u64 draw_axis(Call& c, u64 hwnd, u32 axes, u64 result, FrameClip clip = {}) {
    if (!axes) return result;
    WindowRequest request{WindowOp::Lookup};
    request.window.hwnd = hwnd;
    auto reply = client().window(request);
    const auto& w = reply.window;
    if (reply.error || w.tid != t_self->tid) return result;
    bool vertical = !(axes & horizontal_scroll);
    axes &= ~(vertical ? vertical_scroll : horizontal_scroll);
    auto f = frame_insets(w);
    int right = w.width - f.right, bottom = w.height - f.bottom;
    int x = vertical ? right : f.left, y = vertical ? f.top : bottom;
    int thickness = frame_px(scroll_thickness, w.dpi);
    int r = vertical ? x + thickness : right, b = vertical ? bottom : y + thickness;
    if ((w.style & (vertical ? vertical_scroll : horizontal_scroll)) && r > x && b > y) {
        if (auto dc = acquire_dc(hwnd, true)) {
            clip_dc(dc, clip);
            if (!clip) bars[hwnd * 2 + vertical].dirty = false;
            if (!vertical && (w.style & vertical_scroll)) paint_scroll_corner(dc, right, bottom, thickness);
            // During a line/page notification USER32 owns the button faces.
            // Repaint the thumb without raising a held button on SetScrollInfo.
            auto state = active_track(hwnd);
            if (state && bool(state->flags & 2) == vertical && state->command < 4) {
                if (vertical) y += thickness, b -= thickness;
                else x += thickness, r -= thickness;
            }
            clip_dc(dc, x, y, r, b);
            DrawScrollPacket packet{hwnd, dc, vertical, 0};
            auto finish = [=](Call& next, NTSTATUS, u64, u32) {
                release_dc(dc);
                return draw_axis(next, hwnd, axes, result, clip);
            };
            if (ok(dispatch_user_callback(c, callback_slot::DrawScrollbar, &packet, sizeof(packet), finish))) return 0;
            release_dc(dc);
        }
    }
    return draw_axis(c, hwnd, axes, result, std::move(clip));
}

u64 show_bars(Call& c, const WindowInfo& w, u32 mask, bool show, u64 result) {
    u32 style = show ? w.style | mask : w.style & ~mask;
    if (style == w.style) return result;
    WindowRequest change{WindowOp::SetLong};
    change.window.hwnd = w.hwnd;
    change.index = -16;
    change.flags = 4;
    change.value = style;
    auto reply = client().window(change);
    if (reply.error) return 0;
    auto& next = reply.window;
    if (style & 0x10000000) {
        QueueRequest req{QueueOp::Invalidate};
        req.msg.hwnd = w.hwnd;
        req.flags = 5;
        client().user_queue(req);
    }
    auto resize = [hwnd = w.hwnd, result](Call& call, u64) -> u64 {
        // WM_NCPAINT can reenter the control, change either axis or destroy it.
        WindowRequest req{WindowOp::Lookup};
        req.window.hwnd = hwnd;
        auto current = client().window(req);
        if (current.error) return result;
        const auto& target = current.window;
        auto f = frame_insets(target);
        u32 size = u16(std::max(0, target.width - f.left - f.right)) |
                   (u32(std::max(0, target.height - f.top - f.bottom)) << 16);
        return call_window_proc(call, target, 5, 0, size, [result](Call&, u64) { return result; });
    };
    // The first visible bar can create the window's theme state. Give the
    // window its normal WM_NCPAINT rather than bypassing DefWindowProc.
    if (style & 0x10000000) return call_window_proc(c, next, 0x85, 1, 0, resize);
    return resize(c, 0);
}

NTSYS(NtUserShowScrollBar) {
    auto axis = c.arg32(1);
    if (axis > 3 || axis == 2) return 0;
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = c.arg(0);
    auto reply = client().window(req);
    if (reply.error || reply.window.tid != t_self->tid) return 0;
    u32 mask = axis == 3 ? horizontal_scroll | vertical_scroll : axis ? vertical_scroll : horizontal_scroll;
    return show_bars(c, reply.window, mask, c.arg32(2), 1);
}

NTSYS(NtUserEnableScrollBar) {
    u32 which = c.arg32(1), arrows = c.arg32(2);
    if (which == 2 || which > 3 || arrows > 3) return messages::fail(87);
    auto reply = messages::lookup(c.arg(0));
    if (reply.error) return messages::fail(reply.error);
    const auto& w = reply.window;
    if (w.tid != t_self->tid) return messages::fail(5);
    u32 changed = 0;
    for (u32 axis = 0; axis < 2; ++axis) {
        if (which != 3 && which != axis) continue;
        auto& bar = bars[w.hwnd * 2 + axis];
        WindowBar next = bar;
        next.disabled = arrows ? bar.disabled | arrows : 0;
        if (next.disabled == bar.disabled || !publish_bar(w.hwnd, axis, next)) continue;
        next.dirty = true;
        bar = next;
        changed |= axis ? vertical_scroll : horizontal_scroll;
    }
    if (changed && (w.style & 0x10000000)) return draw_axis(c, w.hwnd, changed & w.style, 1);
    return changed != 0;
}

u64 scroll_info(Call& c, bool set) {
    auto& vm = AddressSpace::get();
    // SBGetParms gets the shared axis as arg 2 and the output SCROLLINFO as arg 3.
    u64 ptr = c.arg(set ? 2 : 3);
    if (c.arg32(1) > 1 || !vm.readable(ptr, 24)) return 0;
    auto& si = *gp<ScrollInfo>(ptr);
    if ((si.size != 24 && si.size != 28) || (!set && !vm.writable(ptr, si.size))) return 0;
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = c.arg(0);
    auto reply = client().window(req);
    if (reply.error || reply.window.tid != t_self->tid) return 0;
    auto& bar = bars[reply.window.hwnd * 2 + c.arg32(1)];
    if (!set) {
        if (si.mask & 1) si.min = bar.min, si.max = bar.max;
        if (si.mask & 2) si.page = bar.page;
        if (si.mask & 4) si.pos = bar.pos;
        if ((si.mask & 16) && si.size == 28) {
            auto state = active_track(reply.window.hwnd);
            si.track = bar.pos;
            if (state && ((state->flags >> 1) & 1) == c.arg32(1)) {
                // USER32 updates committed only after SB_THUMBTRACK returns.
                if (state->command == 4) si.track = state->pending;
                else if (!user_view()->capture) si.track = state->committed;
            }
        }
        return 1;
    }
    auto previous = bar;
    if (si.mask & 1) bar.min = si.min, bar.max = std::max(si.min, si.max);
    if (si.mask & 2) bar.page = si.page;
    if (si.mask & 4) bar.pos = si.pos;
    bar.page = std::min<i64>(bar.page, i64(bar.max) - bar.min + 1);
    bar.pos = std::clamp(bar.pos, bar.min, bar.last());
    auto& w = reply.window;
    if ((si.mask & 3) && (si.mask & 8)) bar.disabled = bar.last() > bar.min ? 0 : 3;
    if (previous != bar && !publish_bar(w.hwnd, c.arg32(1), bar)) {
        bar = previous;
        return 0;
    }
    u32 flag = c.arg32(1) ? vertical_scroll : horizontal_scroll;
    if (!c.arg32(3) && (w.style & flag) && previous.pos != bar.pos &&
        previous.min == bar.min && previous.max == bar.max && previous.page == bar.page &&
        previous.disabled == bar.disabled)
        acknowledge_thumb(w.hwnd, c.arg32(1), previous, bar.pos);
    if (si.mask & 3) {
        bool show = bar.last() > bar.min || (si.mask & 8);
        if (show != bool(w.style & flag)) {
            bar.dirty = !show || !(w.style & 0x10000000);
            return show_bars(c, w, flag, show, bar.pos);
        }
    }
    // A visibility transition already sent WM_NCPAINT. Repeating the same
    // SCROLLINFO must not overwrite that frame with a classic thumb.
    if (previous != bar) bar.dirty = true;
    if (bar.dirty && c.arg32(3) && (w.style & flag) && (w.style & 0x10000000))
        return draw_axis(c, w.hwnd, flag, bar.pos);
    return bar.pos;
}
NTSYS(NtUserSetScrollInfo) { return scroll_info(c, true); }
NTSYS(NtUserSBGetParms) { return scroll_info(c, false); }
} // namespace

u64 paint_scrollbars(Call& c, const WindowInfo& w, u64 result, FrameClip clip) {
    return draw_axis(c, w.hwnd, w.style & (horizontal_scroll | vertical_scroll), result, std::move(clip));
}

u64 track_scrollbar(Call& c, const WindowInfo& w, u32 hit, u64 point) {
    const u32 axis = hit == 7 ? vertical_scroll : horizontal_scroll;
    if (tracking_window || scroll_tracking() || w.tid != t_self->tid || !(w.style & axis) ||
        (w.style & 0x08000000)) return 0;
    auto& bar = bars[w.hwnd * 2 + (hit == 7)];
    if (bar.last() <= bar.min) return 0;
    struct Packet { u64 hwnd, point; u32 hit, mode; } packet{w.hwnd, point, hit, 0};
    tracking_window = w.hwnd;
    auto finish = [hwnd = w.hwnd, axis](Call& next, NTSTATUS, u64, u32) -> u64 {
        tracking_window = 0;
        return draw_axis(next, hwnd, axis, 0);
    };
    auto status = dispatch_user_callback(c, callback_slot::TrackScrollbar, &packet, sizeof(packet), finish);
    if (!ok(status)) return finish(c, status, 0, 0);
    return 0;
}

u64 cancel_scrollbar(Call& c, u64 hwnd) {
    if (!active_track(hwnd) || user_view()->capture != hwnd) return 0;
    struct Packet { u64 hwnd; u32 cancel, pad; } packet{hwnd, 1, 0};
    dispatch_user_callback(c, callback_slot::CancelScrollbar, &packet, sizeof(packet), [](Call&, NTSTATUS, u64, u32) -> u64 { return 0; });
    return 0;
}
} // namespace nt

void nt::attach_control_state() {
    // Win11 USER32 dereferences this pointer even when painting an idle
    // ScrollBar. Its modal loop publishes a tracking context in the slot
    // for nested SIF_TRACKPOS queries; don't reset it on callback reentry.
    // Match __ClientThreadSetup, including threads attached before callback 84.
    *gp<u64>(t_self->teb + teb::TrackingPointer) = t_self->teb + teb::TrackingStorage;
}

void nt::release_control_state(u64 hwnd) {
    bars.erase(hwnd * 2);
    bars.erase(hwnd * 2 + 1);
}
