#pragma once
#include "window.hpp"
#include "system_colors.hpp"

namespace nt {
struct FrameInsets { int left, top, right, bottom; };

struct FrameMetrics {
    int border, caption, button, buttons;
    bool sizing;
};

// SM_CXEDGE/SM_CYEDGE and AdjustWindowRectExForDpi stay at two device
// pixels on Win11, even when caption and sizing metrics scale.
constexpr int client_edge = 2;

constexpr FrameMetrics frame_metrics(u32 style, u32 exstyle, u32 dpi = 96) {
    auto px = [dpi](int n) { return frame_px(n, dpi); };
    bool caption = (style & 0xc00000) == 0xc00000;
    bool tool = exstyle & 0x80;
    bool thick = style & 0x40000;
    bool sizing = thick && !(style & 0x21000000);
    bool modal = exstyle & 1; // WS_EX_DLGMODALFRAME
    bool edge = (exstyle & 0x20000) && !modal; // WS_EX_STATICEDGE
    int border;
    if (caption || thick) {
        border = padded_frame(dpi);
        if (!(style & 0xc00000) && !modal) --border;
        if (edge) --border;
    } else if (modal || (style & 0x400000)) {
        border = fixed_frame - edge;
    } else {
        border = int(bool(style & 0x800000)) + edge;
    }
    if (exstyle & 0x200) border += client_edge; // WS_EX_CLIENTEDGE
    int buttons = caption && (style & 0x80000) ? (!tool && (style & 0x30000) ? 3 : 1) : 0;
    return {border, caption ? caption_height(dpi) : 0, px(tool ? 26 : 42), buttons, sizing};
}

constexpr FrameInsets frame_insets(u32 style, u32 exstyle, u32 dpi = 96) {
    auto m = frame_metrics(style, exstyle, dpi);
    return {m.border, m.border + m.caption, m.border, m.border};
}

constexpr bool has_menu(const WindowInfo& w) {
    return w.menu && (w.style & 0xc0000000u) != 0x40000000u;
}
constexpr int scroll_thickness = 17;
constexpr u32 horizontal_scroll = 0x100000, vertical_scroll = 0x200000;
constexpr FrameInsets frame_insets(const WindowInfo& w) {
    auto frame = frame_insets(w.style, w.exstyle, w.dpi);
    if (has_menu(w)) frame.top += menu_bar_height(w.dpi);
    if (w.style & vertical_scroll) frame.right += frame_px(scroll_thickness, w.dpi);
    if (w.style & horizontal_scroll) frame.bottom += frame_px(scroll_thickness, w.dpi);
    return frame;
}

// Windows HT* values. Keep the right and bottom edges exclusive like RECT.
inline int frame_hit_test(const WindowInfo& w, int screen_x, int screen_y) {
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    const auto x = i64(screen_x) - w.x, y = i64(screen_y) - w.y;
    if (x < 0 || y < 0 || x >= w.width || y >= w.height) return 0;
    const auto right = w.width - x, bottom = w.height - y;
    const int b = m.border;
    if (x < b || right <= b || y < b || bottom <= b) {
        if (!m.sizing) return 18; // HTBORDER
        if (y < b) return x < b * 2 ? 13 : right <= b * 2 ? 14 : 12;
        if (bottom <= b) return x < b * 2 ? 16 : right <= b * 2 ? 17 : 15;
        if (x < b) return y < b * 2 ? 13 : bottom <= b * 2 ? 16 : 10;
        return y < b * 2 ? 14 : bottom <= b * 2 ? 17 : 11;
    }
    if (y >= b + m.caption) {
        if (has_menu(w) && y < b + m.caption + menu_bar_height(w.dpi)) return 5;
        int thickness = frame_px(scroll_thickness, w.dpi);
        bool v = (w.style & vertical_scroll) && right <= b + thickness;
        bool h = (w.style & horizontal_scroll) && bottom <= b + thickness;
        if (v && h) return 18;
        return v ? 7 : h ? 6 : 1;
    }
    if (right <= b + m.buttons * m.button) {
        if (right <= b + m.button) return 20;
        if (right <= b + 2 * m.button) return w.style & 0x10000 ? 9 : 2;
        return w.style & 0x20000 ? 8 : 2;
    }
    return 2; // HTCAPTION
}
}  // namespace nt
