#include <algorithm>
#include <cstring>
#include "frame.hpp"
#include "menu.hpp"
#include "theme_paint.hpp"
#include "system_colors.hpp"
#include "frame_geometry.hpp"
#include "gdi/gdi.hpp"
#include "kernel_client.hpp"
#include "position.hpp"
#include "scroll.hpp"
#include "surface.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "vm.hpp"

namespace nt {
namespace {

void calc_client(const WindowInfo& w, u64 lp) {
    // RECT for FALSE, NCCALCSIZE_PARAMS.rgrc[0] for TRUE.
    struct Rect { i32 left, top, right, bottom; } r;
    auto& vm = AddressSpace::get();
    if (!vm.readable(lp, sizeof(r)) || !vm.writable(lp, sizeof(r))) return;
    std::memcpy(&r, gp<void>(lp), sizeof(r));
    auto a = frame_insets(w);
    r.left = std::min<i64>(r.right, i64(r.left) + a.left);
    r.top = std::min<i64>(r.bottom, i64(r.top) + a.top);
    r.right = std::max<i64>(r.left, i64(r.right) - a.right);
    r.bottom = std::max<i64>(r.top, i64(r.bottom) - a.bottom);
    std::memcpy(gp<void>(lp), &r, sizeof(r));
}

u64 notify(Call& c, const WindowInfo& w, u32 msg, u64 wp, u64 lp) {
    return call_window_proc(c, w, msg, wp, lp, [](Call&, u64) { return 0; });
}

u64 system_command(Call& c, const WindowInfo& w, u64 wp) {
    WindowRequest req{WindowOp::Display};
    req.window.hwnd = w.hwnd;
    switch (wp & 0xfff0) {
        case 0xf000: { // SC_SIZE: WMSZ_* to xdg_toplevel_resize_edge
            static constexpr u32 edges[] = {0, 4, 8, 1, 5, 9, 2, 6, 10};
            unsigned side = wp & 15;
            if (side > 8 || !frame_metrics(w.style, w.exstyle, w.dpi).sizing) return 0;
            if (!side) return keyboard_move_size(c, w, true);
            req.flags = 2;
            req.value = edges[side];
            break;
        }
        case 0xf010: // SC_MOVE
            if (!(wp & 15)) return keyboard_move_size(c, w, false);
            req.flags = 1;
            break;
        case 0xf020: show_window(c, w.hwnd, 6); return 0;
        case 0xf030: show_window(c, w.hwnd, 3); return 0;
        case 0xf120: show_window(c, w.hwnd, 9); return 0;
        case 0xf060: return notify(c, w, 0x10, 0, 0); // allow WM_CLOSE veto
        default: return 0;
    }
    client().window(req);
    return 0;
}
}  // namespace

bool managed_caption(const WindowInfo& w) {
    return !w.parent && (w.style & 0xc00000) == 0xc00000 && frame_visual(w) != FrameMode::Classic;
}

u64 paint_frame(Call& c, const WindowInfo& w, bool active, WindowCompletion done, FrameClip clip) {
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    if (w.parent && m.border) paint_child_border(w.hwnd, w.width, w.height, m.border, w.exstyle, clip);
    if (w.parent || (!m.border && !m.caption && !has_menu(w))) return done(c, 0);
    auto s = surface(w.hwnd);
    if (!s) return done(c, 0);
    if (!m.border && !m.caption) return draw_menu(c, w, active, s, std::move(done), clip);
    return paint_native_frame(c, w, active, [w, active, s, done = std::move(done), clip](Call& next, u64 result) mutable {
        if (!clip) s->frame_alpha = static_cast<FrameAlpha>(result);
        if (has_menu(w)) return draw_menu(next, w, active, s, std::move(done), clip);
        if (clip && frame_visual(w) == FrameMode::Composited) {
            for (auto r : *clip) present(*s, r.left, r.top, r.right-r.left, r.bottom-r.top);
        } else finish_surface(*s, SurfaceUpdate::Frame);
        return done(next, 0);
    }, clip);
}

u64 frame_proc(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp) {
    // UxTheme handles SC_HSCROLL / SC_VSCROLL in DefWindowProc. Preserve
    // the hit code and screen point, and let the application veto the command.
    if ((message == 0xa1 || message == 0xa3) && (wp == 6 || wp == 7))
        return notify(c, w, 0x112, (wp == 6 ? 0xf080 : 0xf070) | wp, lp);
    switch (message) {
        case 0x1f: return cancel_scrollbar(c, w.hwnd); // WM_CANCELMODE
        case 0x83: calc_client(w, lp); break;
        case 0x84: return frame_hit_test(w, i16(lp), i16(lp >> 16), frame_visual(w));
        case 0x85:
        case 0x86: {
            if (message == 0x86 && lp == UINT64_MAX) {
                if (!managed_caption(w)) return 1;
                // UxTheme forwards activation with lParam = -1 and paints
                // the bars itself. Update only the managed frame and menu.
                return paint_frame(c, w, wp != 0, [](Call&, u64) -> u64 { return 1; });
            }
            FrameClip clip;
            if (message == 0x85 && wp > 1) {
                auto& entry = user_view()->windows[u16(w.hwnd)];
                if (entry.handle != w.hwnd) return 0;
                auto r = entry.window;
                clip = frame_clip(wp, {r.left, r.top, r.right, r.bottom});
                if (clip->empty()) return 0;
            }
            bool active = message == 0x86 ? wp != 0 : user_view()->foreground == w.hwnd;
            return paint_frame(c, w, active, [w, message, clip](Call& next, u64) {
                return paint_scrollbars(next, w, message == 0x86, clip);
            }, clip);
        }
        case 0xa1: // WM_NCLBUTTONDOWN: send through WndProc so apps can intercept commands.
            if (wp == 5 && has_menu(w)) return open_menu(c, w, 0, i16(lp), i16(lp >> 16));
            if (wp == 2) return notify(c, w, 0x112, 0xf012, lp);
            if (wp >= 10 && wp <= 17) return notify(c, w, 0x112, 0xf001 + wp - 10, lp);
            if (wp == 3 && (w.style & 0x80000)) {
                auto f = frame_insets(w.style, w.exstyle, w.dpi);
                return open_system_menu(c, w, w.x + f.left, w.y + f.top, false);
            }
            if (wp == 20 || wp == 8 || wp == 9) return track_caption_button(c, w, wp, lp);
            break;
        case 0xa3: // WM_NCLBUTTONDBLCLK
            if (wp == 3 && (w.style & 0x80000) && system_close_enabled(w))
                return notify(c, w, 0x112, 0xf060, lp);
            if (wp == 20 || wp == 8 || wp == 9) return track_caption_button(c, w, wp, lp);
            if (wp == 2 && (w.style & 0x10000))
                return notify(c, w, 0x112, w.style & 0x1000000 ? 0xf120 : 0xf030, lp);
            break;
        case 0xa4: // WM_NCRBUTTONDOWN
            if ((wp == 2 || wp == 3) && (w.style & 0x80000)) return track_caption_context(c, w);
            break;
        case 0x112:
            if (((wp & 0xfff0) == 0xf070 || (wp & 0xfff0) == 0xf080) && ((wp & 15) == 6 || (wp & 15) == 7))
                return track_scrollbar(c, w, wp & 15, lp);
            if ((wp & 0xfff0) == 0xf100 && lp == ' ' && (w.style & 0x80000)) {
                auto f = frame_insets(w.style, w.exstyle, w.dpi);
                return open_system_menu(c, w, w.x + f.left, w.y + f.top, true);
            }
            if ((wp & 0xfff0) == 0xf100 && has_menu(w)) // SC_KEYMENU
                return open_menu(c, w, lp ? u16(lp) : menu_bar_key);
            return system_command(c, w, wp);
    }
    return 0;
}
}  // namespace nt
