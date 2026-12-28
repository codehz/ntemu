#include <algorithm>
#include <unordered_map>
#include "callback.hpp"
#include "gdi/gdi.hpp"
#include "csr.hpp"
#include "user_table.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "image.hpp"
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
    auto& w = shared->windows[u16(c.arg(0))];
    if (!w.handle || w.handle != c.arg(0) || w.tid != t_self->tid || w.fnid != 0x2a2 ||
        !vm.readable(w.client_extra, 8)) return 0;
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
};
thread_local std::unordered_map<u64, WindowBar> bars;

// Win11 x64 USER32 publishes its modal tracking record through TEB+0x918.
// The full position survives capture release through SB_THUMBPOSITION.
u64 scroll_tracking() { return *gp<u64>(t_self->teb + 0x920); }
thread_local u64 tracking_window;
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

// USER32 callback 137 paints only the classic bar. The v6 assembly exports
// the corresponding theme painter, using HWND rather than a desktop WND.
struct ScrollExports {
    u64 draw, detach;
};

ScrollExports scroll_exports() {
    if (common_controls_path().empty() || !(user_view()->flags & 0x10)) return {};
    auto& vm = AddressSpace::get();
    for (const auto& section : vm.sections()) {
        if (!section->image || section->nt_path != common_controls_path() ||
            vm.section_at(section->mapped_base) != section) continue;
        return {pe_export(section->mapped_base, "DrawScrollBar"),
                pe_export(section->mapped_base, "DetachScrollBars")};
    }
    return {};
}

u64 draw_axis(Call& c, u64 hwnd, u32 axes, u64 result, WindowCompletion done) {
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
    UserWindow::Rect bounds{x, y, r, b};
    if ((w.style & (vertical ? vertical_scroll : horizontal_scroll)) && r > x && b > y) {
        if (auto dc = acquire_dc(hwnd, true)) {
            if (!vertical && (w.style & vertical_scroll)) paint_scroll_corner(dc, right, bottom, thickness);
            // During a line/page notification USER32 owns the button faces.
            // Repaint the thumb without raising a held button on SetScrollInfo.
            auto state = active_track(hwnd);
            if (state && bool(state->flags & 2) == vertical && state->command < 4) {
                if (vertical) y += thickness, b -= thickness;
                else x += thickness, r -= thickness;
            }
            clip_dc(dc, x, y, r, b);
            auto api = scroll_exports();
            auto rsp = c.rsp();
            auto rect = align_down(rsp - sizeof(bounds), 16);
            if (api.draw && api.detach && AddressSpace::get().writable(rect, sizeof(bounds))) {
                *gp<UserWindow::Rect>(rect) = bounds;
                c.reg(REG_RSP) = rect;
                auto entry = w;
                entry.proc = api.draw;
                // DrawScrollBar seeds its private range from GetScrollInfo.
                // The system bar remains owned and tracked by USER32, so
                // release the temporary control state before the next change.
                return call_window_proc(c, entry, dc, rect, vertical, [=](Call& next, u64) mutable {
                    next.reg(REG_RSP) = rsp;
                    release_dc(dc);
                    entry.proc = api.detach;
                    return call_window_proc(next, entry, 0, 0, 0, [=](Call& last, u64) {
                        return draw_axis(last, hwnd, axes, result, done);
                    });
                });
            }
            DrawScrollPacket packet{hwnd, dc, vertical, 0};
            auto finish = [=](Call& next, NTSTATUS, u64, u32) {
                release_dc(dc);
                return draw_axis(next, hwnd, axes, result, done);
            };
            if (ok(dispatch_user_callback(c, 137, &packet, sizeof(packet), finish))) return 0;
            release_dc(dc);
        }
    }
    return draw_axis(c, hwnd, axes, result, std::move(done));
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
    if (client().window(publish).error) return 0;
    u32 flag = c.arg32(1) ? vertical_scroll : horizontal_scroll;
    if (si.mask & 3) {
        bool show = bar.last() > bar.min || (si.mask & 8);
        if (show != bool(w.style & flag)) return show_bars(c, w, flag, show, bar.pos);
    }
    if (c.arg32(3) && (w.style & flag) && (w.style & 0x10000000))
        return draw_axis(c, w.hwnd, flag, bar.pos, {});
    return bar.pos;
}
NTSYS(NtUserSetScrollInfo) { return scroll_info(c, true); }
NTSYS(NtUserSBGetParms) { return scroll_info(c, false); }
} // namespace

u64 paint_scrollbars(Call& c, const WindowInfo& w, u64 result, WindowCompletion done) {
    return draw_axis(c, w.hwnd, w.style & (horizontal_scroll | vertical_scroll), result, std::move(done));
}

u64 track_scrollbar(Call& c, const WindowInfo& w, u32 hit, u64 point) {
    const u32 axis = hit == 7 ? vertical_scroll : horizontal_scroll;
    if (tracking_window || scroll_tracking() || w.tid != t_self->tid || !(w.style & axis) ||
        (w.style & 0x08000000)) return 0;
    auto& bar = bars[w.hwnd * 2 + (hit == 7)];
    if (bar.last() <= bar.min) return 0;
    // The normal nonclient path takes screen coordinates and HT[HV]SCROLL.
    struct Packet { u64 hwnd, point; u32 hit, mode; } packet{w.hwnd, point, hit, 0};
    auto finish = [hwnd = w.hwnd, axis](Call& next, NTSTATUS, u64, u32) -> u64 {
        tracking_window = 0;
        return draw_axis(next, hwnd, axis, 0, {});
    };
    if (ok(dispatch_user_callback(c, 139, &packet, sizeof(packet), finish))) tracking_window = w.hwnd;
    return 0;
}

u64 cancel_scrollbar(Call& c, u64 hwnd) {
    if (!active_track(hwnd) || user_view()->capture != hwnd) return 0;
    struct Packet { u64 hwnd; u32 cancel, pad; } packet{hwnd, 1, 0};
    dispatch_user_callback(c, 135, &packet, sizeof(packet), [](Call&, NTSTATUS, u64, u32) -> u64 { return 0; });
    return 0;
}
} // namespace nt

void nt::attach_control_state() {
    // Win11 USER32 dereferences this pointer even when painting an idle
    // ScrollBar. Its modal loop publishes a tracking context in the slot
    // for nested SIF_TRACKPOS queries; don't reset it on callback reentry.
    // Match __ClientThreadSetup, including threads attached before callback 84.
    *gp<u64>(t_self->teb + 0x918) = t_self->teb + 0x920;
}

void nt::release_control_state(u64 hwnd) {
    bars.erase(hwnd * 2);
    bars.erase(hwnd * 2 + 1);
}
