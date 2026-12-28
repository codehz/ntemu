#pragma once
#include "window.hpp"

namespace nt {
struct FrameInsets { int left, top, right, bottom; };

struct FrameMetrics {
    int border, caption, button, buttons;
    bool sizing;
};

constexpr FrameMetrics frame_metrics(u32 style, u32 exstyle, u32 dpi = 96) {
    auto px = [dpi](int n) { return int((n * u64(dpi) + 48) / 96); };
    bool caption = (style & 0xc00000) == 0xc00000;
    bool tool = exstyle & 0x80;
    bool sizing = (style & 0x40000) && !(style & 0x21000000);
    int border = sizing ? 8 : style & 0x400000 ? 3 : style & 0x800000 ? 1 : 0;
    if (exstyle & 0x200) border += 2; // WS_EX_CLIENTEDGE
    if (exstyle & 0x20000) ++border; // WS_EX_STATICEDGE
    int buttons = caption && (style & 0x80000) ? (!tool && (style & 0x30000) ? 3 : 1) : 0;
    return {px(border), caption ? px(tool ? 22 : 30) : 0, px(tool ? 26 : 42), buttons, sizing};
}

constexpr FrameInsets frame_insets(u32 style, u32 exstyle, u32 dpi = 96) {
    auto m = frame_metrics(style, exstyle, dpi);
    return {m.border, m.border + m.caption, m.border, m.border};
}

constexpr bool has_menu(const WindowInfo& w) {
    return w.menu && (w.style & 0xc0000000u) != 0x40000000u;
}
constexpr int menu_height = 22;
constexpr int scroll_thickness = 17;
constexpr u32 horizontal_scroll = 0x100000, vertical_scroll = 0x200000;
constexpr FrameInsets frame_insets(const WindowInfo& w) {
    auto frame = frame_insets(w.style, w.exstyle);
    if (has_menu(w)) frame.top += menu_height;
    if (w.style & vertical_scroll) frame.right += scroll_thickness;
    if (w.style & horizontal_scroll) frame.bottom += scroll_thickness;
    return frame;
}

// Windows HT* values. Keep the right and bottom edges exclusive like RECT.
inline int frame_hit_test(const WindowInfo& w, int screen_x, int screen_y, u32 dpi = 96) {
    auto m = frame_metrics(w.style, w.exstyle, dpi);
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
        if (has_menu(w) && y < b + m.caption + menu_height) return 5;
        bool v = (w.style & vertical_scroll) && right <= b + scroll_thickness;
        bool h = (w.style & horizontal_scroll) && bottom <= b + scroll_thickness;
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
