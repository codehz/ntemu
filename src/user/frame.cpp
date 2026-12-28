#include <algorithm>
#include <cairo/cairo.h>
#include <cstring>
#include "frame.hpp"
#include "menu.hpp"
#include "frame_geometry.hpp"
#include "gdi/gdi.hpp"
#include "kernel_client.hpp"
#include "position.hpp"
#include "scroll.hpp"
#include "surface.hpp"
#include "vm.hpp"

namespace nt {
namespace {
void draw_caption(cairo_t* cr, const WindowInfo& w, FrameMetrics m, int width) {
    cairo_translate(cr, m.border, m.border);
    width -= 2 * m.border;
    if (width <= 0) return;
    cairo_rectangle(cr, 0, 0, width, m.caption);
    cairo_clip(cr);
    // Clip in device pixels; draw glyphs in 96-DPI units around scaled centers.
    double scale = w.dpi / 96.;
    cairo_scale(cr, scale, scale);
    cairo_set_line_width(cr, 1.25);
    auto line = [cr](double x, double y, double end_x, double end_y) {
        cairo_move_to(cr, x, y);
        cairo_line_to(cr, end_x, end_y);
    };
    for (int i = 0; i < m.buttons; ++i) {
        double x = (width - i * m.button - m.button / 2) / scale, y = (m.caption / 2) / scale;
        bool enabled = !i || (w.style & (i == 1 ? 0x10000 : 0x20000));
        cairo_set_source_rgba(cr, 1, 1, 1, enabled ? 1 : 0.35);
        if (!i) {
            line(x - 5, y - 5, x + 5, y + 5);
            line(x + 5, y - 5, x - 5, y + 5);
        } else if (i == 2) {
            line(x - 5, y + 3, x + 5, y + 3);
        } else if (w.style & 0x1000000) {
            cairo_rectangle(cr, x - 5, y - 3, 8, 8);
            line(x - 3, y - 3, x - 3, y - 5);
            cairo_line_to(cr, x + 5, y - 5);
            cairo_line_to(cr, x + 5, y + 3);
            cairo_line_to(cr, x + 3, y + 3);
        } else {
            cairo_rectangle(cr, x - 5, y - 5, 10, 10);
        }
        cairo_stroke(cr);
    }
    double available = (width - m.buttons * m.button) / scale - 8;
    if (available <= 0 || w.title.empty()) return;
    cairo_rectangle(cr, 0, 0, available, m.caption / scale);
    cairo_clip(cr);
    cairo_set_source_rgb(cr, 1, 1, 1);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, 6, m.caption / (2 * scale) + 5);
    cairo_show_text(cr, narrow(w.title).c_str());
}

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
            if (!side || side > 8 || !frame_metrics(w.style, w.exstyle, w.dpi).sizing) return 0;
            req.flags = 2;
            req.value = edges[side];
            break;
        }
        case 0xf010: req.flags = 1; break; // SC_MOVE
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

u64 paint_frame(Call& c, const WindowInfo& w, bool active, WindowCompletion done) {
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    if (w.parent && m.border) paint_child_border(w.hwnd, w.width, w.height, m.border, w.exstyle);
    if (w.parent || (!m.border && !m.caption && !has_menu(w))) return done(c, 0);
    auto s = surface(w.hwnd);
    if (!s) return done(c, 0);
    auto image = cairo_image_surface_create_for_data(reinterpret_cast<unsigned char*>(s->pixels),
        CAIRO_FORMAT_RGB24, s->width, s->height, s->width * 4);
    auto cr = cairo_create(image);
    // Do not overwrite the client even when WM_NCPAINT follows WM_PAINT.
    int b = m.border;
    if (active) cairo_set_source_rgb(cr, 0.10, 0.29, 0.48);
    else cairo_set_source_rgb(cr, 0.36, 0.39, 0.42);
    cairo_rectangle(cr, 0, 0, s->width, b + m.caption);
    cairo_rectangle(cr, 0, s->height - b, s->width, b);
    cairo_rectangle(cr, 0, 0, b, s->height);
    cairo_rectangle(cr, s->width - b, 0, b, s->height);
    cairo_fill(cr);
    if (m.caption) draw_caption(cr, w, m, s->width);
    cairo_destroy(cr);
    cairo_surface_destroy(image);
    if (has_menu(w)) return draw_menu(c, w, std::move(s), std::move(done));
    present(*s, 0, 0, s->width, s->height);
    return done(c, 0);
}

u64 frame_proc(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp) {
    switch (message) {
        case 0x1f: return cancel_scrollbar(c, w.hwnd); // WM_CANCELMODE
        case 0x83: calc_client(w, lp); break;
        case 0x84: return frame_hit_test(w, i16(lp), i16(lp >> 16));
        case 0x85:
        case 0x86:
            if (message == 0x86 && lp == UINT64_MAX) return 1;
            return paint_frame(c, w, message == 0x85 || wp, [w, message](Call& next, u64) {
                return paint_scrollbars(next, w, message == 0x86);
            });
        case 0xa1: // WM_NCLBUTTONDOWN: send through WndProc so apps can intercept commands.
            if (wp == 6 || wp == 7) return track_scrollbar(c, w, wp, lp);
            if (wp == 5 && has_menu(w)) return open_menu(c, w, i16(lp));
            if (wp == 2) return notify(c, w, 0x112, 0xf012, lp);
            if (wp >= 10 && wp <= 17) return notify(c, w, 0x112, 0xf001 + wp - 10, lp);
            if (wp == 20) return notify(c, w, 0x112, 0xf060, lp);
            if (wp == 8) return notify(c, w, 0x112, w.style & 0x20000000 ? 0xf120 : 0xf020, lp);
            if (wp != 9) break;
            [[fallthrough]];
        case 0xa3: // HTMAXBUTTON or caption double-click
            if (wp == 6 || wp == 7) return track_scrollbar(c, w, wp, lp);
            if ((wp == 2 || wp == 9) && (w.style & 0x10000))
                return notify(c, w, 0x112, w.style & 0x1000000 ? 0xf120 : 0xf030, lp);
            break;
        case 0x112:
            if ((wp & 0xfff0) == 0xf100 && has_menu(w)) // SC_KEYMENU
                return open_menu(c, w, w.x + frame_insets(w).left, lp ? u16(lp) : menu_bar_key);
            return system_command(c, w, wp);
    }
    return 0;
}
}  // namespace nt
