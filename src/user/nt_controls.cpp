#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include <algorithm>
#include <unordered_map>
#include <vector>
#include "callback.hpp"
#include "gdi/gdi.hpp"
#include "csr.hpp"
#include "abi/user_shared.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "image.hpp"
#include "theme_paint.hpp"
#include "system_colors.hpp"
#include "vm.hpp"
#include "window_call.hpp"
#include "window.hpp"
#include "frame_geometry.hpp"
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
    i32 last() const { return i64(max) - std::max(1u, page) + 1; }
    bool dirty = true;
    bool operator==(const WindowBar&) const = default;
};
thread_local std::unordered_map<u64, WindowBar> bars;

// Win11 x64 USER32 publishes its modal tracking record through TEB+0x918.
// The full position survives capture release through SB_THUMBPOSITION.
u64 scroll_tracking() { return *gp<u64>(t_self->teb + teb::TrackingStorage); }
thread_local u64 tracking_window;
thread_local u64 tracking_range;
struct ScrollHover {
    u64 hwnd;
    u32 axis;
    int command;
    bool operator==(const ScrollHover&) const = default;
};
thread_local ScrollHover hover;
struct ScrollTracking {
    u32 flags, pad;
    u64 window;
    u8 reserved[0x28];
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

// Win11 x64 KernelCallbackTable[137]: draw one window scrollbar. Keep
// the window DC alive across guest syscalls, but never hold the GDI lock.
struct DrawScrollPacket {
    u64 hwnd, dc;
    u32 vertical, pad;
};
static_assert(sizeof(DrawScrollPacket) == 24);

bool themed_bar() {
    return theme_available() && session_color_mode() != ColorMode::HighContrast;
}

// Win11 COMCTL32's window scrollbar uses a full SM_CYVSCROLL / SM_CXHSCROLL
// as the minimum, unlike USER32's half-button minimum for paged ranges.
ScrollLayout scroll_layout(const WindowBar& bar, int extent, int thickness) {
    int button = std::min(thickness, extent / 2);
    int track = extent - 2 * button;
    i64 travel = i64(bar.last()) - bar.min;
    if (!travel || track < thickness) return {button, button, 0, travel != 0};
    i64 count = i64(bar.max) - bar.min + 1;
    int size = std::max(thickness, int((i64(track) * bar.page + count / 2) / count));
    int offset = int(((i64(bar.pos) - bar.min) * (track - size) + travel / 2) / travel);
    return {button, button + offset, size, true};
}

WindowExtraInternal* scroll_extra(u64 hwnd) {
    auto& w = user_view()->windows[u16(hwnd)];
    if (w.handle != hwnd || !w.client_extra || w.extra < sizeof(WindowExtraInternal)) return nullptr;
    u64 ptr = w.client_extra + w.extra - sizeof(WindowExtraInternal);
    return AddressSpace::get().writable(ptr, sizeof(WindowExtraInternal)) ? gp<WindowExtraInternal>(ptr) : nullptr;
}

u64 draw_axis(Call& c, u64 hwnd, u32 axes, u64 result, WindowCompletion done, FrameClip clip = {}, bool classic = false) {
    if (!axes) return done ? done(c, result) : result;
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
    bool themed = !classic && themed_bar();
    if ((w.style & (vertical ? vertical_scroll : horizontal_scroll)) && r > x && b > y) {
        if (auto dc = acquire_dc(hwnd, true)) {
            clip_dc(dc, clip);
            if (!clip) bars[hwnd * 2 + vertical].dirty = false;
            if (!vertical && (w.style & vertical_scroll)) paint_scroll_corner(dc, right, bottom, thickness);
            if (themed) {
                int extent = vertical ? b - y : r - x;
                auto layout = scroll_layout(bars[hwnd * 2 + vertical], extent, thickness);
                clip_dc(dc, x, y, r, b);
                auto track = active_track(hwnd);
                int pressed = track && bool(track->flags & 2) == vertical ? int(track->command) : -1;
                if (pressed < 0 && hover.hwnd == hwnd && hover.axis == (vertical ? vertical_scroll : horizontal_scroll))
                    pressed = 5 + hover.command;
                return paint_scroll_theme(c, w, dc, vertical, {x, y, r, b}, layout, pressed,
                    [=](Call& next, u64 painted) {
                        release_dc(dc);
                        if (!painted) return draw_axis(next, hwnd, axes | (vertical ? vertical_scroll : horizontal_scroll),
                                                       result, done, clip, true);
                        return draw_axis(next, hwnd, axes, result, done, clip);
                    });
            }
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
                return draw_axis(next, hwnd, axes, result, done, clip);
            };
            if (ok(dispatch_user_callback(c, callback_slot::DrawScrollbar, &packet, sizeof(packet), finish))) return 0;
            release_dc(dc);
        }
    }
    return draw_axis(c, hwnd, axes, result, std::move(done), clip);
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
    auto f = frame_insets(next);
    if (style & 0x10000000) {
        QueueRequest req{QueueOp::Invalidate};
        req.msg.hwnd = w.hwnd;
        req.flags = 5;
        client().user_queue(req);
    }
    u32 size = u16(std::max(0, next.width - f.left - f.right)) |
               (u32(std::max(0, next.height - f.top - f.bottom)) << 16);
    auto resize = [next, size](Call& call, u64 value) {
        return call_window_proc(call, next, 5, 0, size, [value](Call&, u64) { return value; });
    };
    if (style & 0x10000000) return paint_scrollbars(c, next, result, resize);
    return resize(c, result);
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
    WindowRequest publish{WindowOp::SetScroll};
    publish.window.hwnd = w.hwnd;
    publish.index = c.arg32(1);
    publish.window.x = bar.min;
    publish.window.y = bar.max;
    publish.value = bar.page | (u64(u32(bar.pos)) << 32);
    if (previous != bar && client().window(publish).error) {
        bar = previous;
        return 0;
    }
    u32 flag = c.arg32(1) ? vertical_scroll : horizontal_scroll;
    if (si.mask & 3) {
        bool show = bar.last() > bar.min || (si.mask & 8);
        if (show != bool(w.style & flag)) return show_bars(c, w, flag, show, bar.pos);
    }
    if (c.arg32(3) && (w.style & flag) && (w.style & 0x10000000)) {
        // Inserting thousands of tree items changes the range far more
        // often than it changes the visible thumb. Never skip WM_NCPAINT.
        if (themed_bar() && !bar.dirty && tracking_window != w.hwnd) {
            auto f = frame_insets(w);
            int length = c.arg32(1) ? w.height - f.top - f.bottom : w.width - f.left - f.right;
            int button = frame_px(scroll_thickness, w.dpi);
            if (scroll_layout(previous, length, button) == scroll_layout(bar, length, button)) return bar.pos;
        }
        return draw_axis(c, w.hwnd, flag, bar.pos, {});
    }
    if (previous != bar) bar.dirty = true;
    return bar.pos;
}
NTSYS(NtUserSetScrollInfo) { return scroll_info(c, true); }
NTSYS(NtUserSBGetParms) { return scroll_info(c, false); }
} // namespace

// Callback 139 has finished reading its private geometry by SetCapture,
// before the first scroll notification can call back into the application.
void restore_scroll_range(u64 hwnd) {
    if (!tracking_range || tracking_window != hwnd) return;
    auto extra = scroll_extra(hwnd);
    if (extra && extra->scroll == tracking_range)
        extra->scroll = reinterpret_cast<u64>(&user_view()->scrolls[u16(hwnd)]);
    tracking_range = 0;
}

bool tracking_theme_dc(Call& c, u64 hwnd) {
    if (!tracking_window || hwnd != tracking_window || !themed_bar()) return false;
    // Callback 139 also requests window DCs to draw classic tracking
    // feedback. Application DCs inside WM_*SCROLL must stay usable.
    auto caller = AddressSpace::get().section_at(guest_caller(c));
    return caller && caller->image && upcase(caller->nt_path).ends_with(u"\\SYSTEM32\\USER32.DLL");
}

u64 scroll_motion(Call& c, u64 hwnd, u32 hit, u64 point) {
    if (tracking_window || !themed_bar()) return 1;
    ScrollHover next{};
    if (hit == 6 || hit == 7) {
        WindowRequest req{WindowOp::Lookup};
        req.window.hwnd = hwnd;
        auto reply = client().window(req);
        const auto& w = reply.window;
        bool v = hit == 7;
        u32 axis = v ? vertical_scroll : horizontal_scroll;
        if (!reply.error && w.tid == t_self->tid && (w.style & axis)) {
            auto rect = user_view()->windows[u16(hwnd)].window;
            auto f = frame_insets(w);
            int p = v ? i16(point >> 16) - rect.top - f.top : i16(point) - rect.left - f.left;
            int extent = v ? w.height - f.top - f.bottom : w.width - f.left - f.right;
            auto layout = scroll_layout(bars[hwnd * 2 + v], extent, frame_px(scroll_thickness, w.dpi));
            int command = p < layout.button ? 0 : p >= extent-layout.button ? 1 : p < layout.start ? 2 :
                          p >= layout.start+layout.length ? 3 : 4;
            next = {hwnd, axis, command};
        }
    }
    if (hover == next) return 1;
    auto old = hover;
    hover = next;
    auto paint = [next](Call& call, u64) -> u64 {
        return next.hwnd ? draw_axis(call, next.hwnd, next.axis, 1, {}) : 1;
    };
    if (old.hwnd && (old.hwnd != next.hwnd || old.axis != next.axis))
        return draw_axis(c, old.hwnd, old.axis, 1, paint);
    return paint(c, 1);
}

u64 paint_scrollbars(Call& c, const WindowInfo& w, u64 result, WindowCompletion done, FrameClip clip) {
    return draw_axis(c, w.hwnd, w.style & (horizontal_scroll | vertical_scroll), result, std::move(done), clip);
}

u64 track_scrollbar(Call& c, const WindowInfo& w, u32 hit, u64 point) {
    const u32 axis = hit == 7 ? vertical_scroll : horizontal_scroll;
    if (tracking_window || scroll_tracking() || w.tid != t_self->tid || !(w.style & axis) ||
        (w.style & 0x08000000)) return 0;
    auto& bar = bars[w.hwnd * 2 + (hit == 7)];
    if (bar.last() <= bar.min) return 0;
    // USER32 snapshots the client-extra range for both hit testing and
    // pixel-to-position conversion. Its unpaged form uses one full button;
    // ending the range at the last legal position preserves logical travel.
    // Never change the shared SCROLLINFO or the application's page size.
    u64 rsp = c.rsp();
    if (bar.page && themed_bar()) {
        auto f = frame_insets(w);
        int extent = hit == 7 ? w.height - f.top - f.bottom : w.width - f.left - f.right;
        int thickness = frame_px(scroll_thickness, w.dpi);
        auto layout = scroll_layout(bar, extent, thickness);
        if (layout.length <= thickness) {
            auto extra = scroll_extra(w.hwnd);
            auto& shared = user_view()->scrolls[u16(w.hwnd)];
            u64 ptr = align_down(rsp - sizeof(UserScroll), 16);
            if (!extra || extra->scroll != reinterpret_cast<u64>(&shared) ||
                !AddressSpace::get().writable(ptr, sizeof(UserScroll))) return 0;
            auto range = gp<UserScroll>(ptr);
            *range = shared;
            range->axes[hit == 7] = {bar.min, bar.last(), 0, bar.pos};
            c.reg(REG_RSP) = ptr;
            extra->scroll = tracking_range = ptr;
        }
    }
    struct Packet { u64 hwnd, point; u32 hit, mode; } packet{w.hwnd, point, hit, 0};
    tracking_window = w.hwnd;
    auto finish = [hwnd = w.hwnd, axis, rsp](Call& next, NTSTATUS, u64, u32) -> u64 {
        restore_scroll_range(hwnd); // Rejected presses never take capture.
        next.reg(REG_RSP) = rsp;
        tracking_window = 0;
        return draw_axis(next, hwnd, axis, 0, {});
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
    if (hover.hwnd == hwnd) hover = {};
    bars.erase(hwnd * 2);
    bars.erase(hwnd * 2 + 1);
}
