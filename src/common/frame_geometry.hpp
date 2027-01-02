#pragma once
#include "window.hpp"
#include "system_colors.hpp"

namespace nt {
struct FrameInsets { int left, top, right, bottom; };

struct FrameMetrics {
    int border, caption, button, buttons;
    bool sizing, maximized;

    // A maximized WS_EX_CLIENTEDGE starts below the caption, not around it.
    constexpr int caption_inset() const { return maximized && caption ? 0 : border; }
};

// SM_CXEDGE/SM_CYEDGE and AdjustWindowRectExForDpi stay at two device
// pixels on Win11, even when caption and sizing metrics scale.
constexpr int client_edge = 2;

constexpr bool maximized_frame(u32 style) {
    return (style & 0x61000000) == 0x01000000; // WS_MAXIMIZE, not a child or iconic
}

// win32k derives WS_EX_WINDOWEDGE on creation and after either style
// changes. UxTheme reads the published bit to count two outer frame pixels.
constexpr u32 window_edge_style(u32 style, u32 exstyle, bool modern = true) {
    constexpr u32 window_edge = 0x100, static_edge = 0x20000, modal = 1;
    constexpr u32 thick = 0x40000, dialog = 0x400000, caption = 0xc00000;
    bool framed = (style & thick) || (style & caption) == dialog || (modern && (style & caption) == caption);
    bool edge = (exstyle & modal) || (!(exstyle & static_edge) && framed);
    return edge ? exstyle | window_edge : exstyle & ~window_edge;
}

constexpr FrameMetrics frame_metrics(u32 style, u32 exstyle, u32 dpi = 96) {
    auto px = [dpi](int n) { return frame_px(n, dpi); };
    bool caption = (style & 0xc00000) == 0xc00000;
    bool tool = exstyle & 0x80;
    bool thick = style & 0x40000;
    bool sizing = thick && !(style & 0x21000000);
    bool modal = exstyle & 1; // WS_EX_DLGMODALFRAME
    bool edge = (exstyle & 0x20000) && !modal; // WS_EX_STATICEDGE
    int border;
    // The host gives us the visible work area, not Win32's overhanging
    // maximized window rectangle. The sizing frame lies outside that area.
    bool maximized = maximized_frame(style);
    if (maximized) {
        border = 0;
    } else if (caption || thick) {
        // With a padded border, UxTheme includes iBorderWidth for both
        // fixed and resizable captions. Only the latter allow sizing hits.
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
    return {border, caption ? caption_height(dpi) : 0, px(tool ? 26 : 42), buttons, sizing, maximized};
}

// LWA_ALPHA scales the entire decorated window. Color keys, application
// regions and layered bitmaps instead supply their own outline.
constexpr bool standard_outline(u32 exstyle, u32 layer_flags, bool shaped) {
    return !shaped && ((exstyle & 0x80000) ? layer_flags == 2 : !layer_flags);
}

constexpr FrameMode window_frame(const WindowInfo& w, FrameMode mode) {
    if (mode != FrameMode::Composited) return mode;
    if (w.parent || (w.style & 0x40000000) || !standard_outline(w.exstyle, w.layer_flags, w.shaped))
        return FrameMode::Basic;
    if ((w.style & 0xc00000) != 0xc00000 && w.class_name != u"#32768") return FrameMode::Basic;
    return mode;
}

// Invisible left/right/bottom margins. The top edge is visible, and a
// sunken WS_EX_CLIENTEDGE is inside the outline, never part of the margin.
constexpr int frame_margin(u32 style, u32 exstyle, u32 dpi) {
    if ((style & 0x21000000) || (style & 0xc00000) != 0xc00000) return 0;
    return frame_metrics(style, exstyle & ~0x200u, dpi).border - frame_px(1, dpi);
}

constexpr int caption_button_width(FrameMetrics m, u32 exstyle, u32 dpi, FrameMode mode) {
    if (mode == FrameMode::Composited) return frame_px(exstyle & 0x80 ? 32 : 46, dpi);
    return mode == FrameMode::Basic ? m.button : frame_px(20, dpi);
}

constexpr FrameInsets frame_insets(u32 style, u32 exstyle, u32 dpi = 96) {
    auto m = frame_metrics(style, exstyle, dpi);
    return {m.border, m.border + m.caption, m.border, m.border};
}

constexpr bool has_menu(const WindowInfo& w) {
    return w.menu && (w.style & 0xc0000000u) != 0x40000000u;
}
constexpr int menu_bar_extent(const WindowInfo& w) {
    return int(w.menu_rows) * menu_item_height(w.dpi) + 1;
}
constexpr int scroll_thickness = 17;
constexpr u32 horizontal_scroll = 0x100000, vertical_scroll = 0x200000;
constexpr FrameInsets frame_insets(const WindowInfo& w) {
    auto frame = frame_insets(w.style, w.exstyle, w.dpi);
    if (has_menu(w)) frame.top += menu_bar_extent(w);
    if (w.style & vertical_scroll) frame.right += frame_px(scroll_thickness, w.dpi);
    if (w.style & horizontal_scroll) frame.bottom += frame_px(scroll_thickness, w.dpi);
    return frame;
}

// Keep the Win11 client insets even without visual styles. SM_CXSIZE and
// SM_CYSIZE include the spacing around a classic push button.
struct CaptionLayout {
    WindowRect icon{}, text{}, buttons[3]{}; // close, maximize/restore, minimize
};

constexpr CaptionLayout caption_layout(const WindowInfo& w, FrameMetrics m, FrameMode mode) {
    bool themed = mode != FrameMode::Classic, flat = mode == FrameMode::Composited;
    CaptionLayout c{};
    int gap = frame_px(2, w.dpi), side = frame_px(16, w.dpi);
    int b = m.caption_inset();
    bool flush = themed || m.maximized;
    int top = b + (flush ? 0 : gap), bottom = b + m.caption - (flush ? 0 : 1 + gap);
    int right = w.width - b - (flush ? 0 : gap);
    if (flat && !m.maximized) top = frame_px(1, w.dpi);
    for (int i = 0; i < m.buttons; ++i) {
        int left = right - caption_button_width(m, w.exstyle, w.dpi, mode);
        if (left < b) { right = b; break; }
        c.buttons[i] = {left, top, right, bottom};
        right = left - (!themed && i == 0 ? gap : 0);
    }
    // uDWM UpdateNCAreaPositionsAndSizes: for a restored standard caption
    // the icon starts one more frame inset inside the client boundary.
    int left = flat && !m.maximized ? 2 * (b - ((w.exstyle & 0x200) ? client_edge : 0)) : b + gap;
    c.text.top = flat ? 0 : b;
    c.text.bottom = b + m.caption - !flat;
    if (m.buttons && !(w.exstyle & 0x81) && left + side <= right) {
        int y = c.text.top + (c.text.bottom - c.text.top - side) / 2;
        c.icon = {left, y, left + side, y + side};
        left += side + (flat ? frame_px(5, w.dpi) : gap);
    }
    c.text.left = left;
    c.text.right = right - gap;
    return c;
}

constexpr bool caption_enabled(const WindowInfo& w, int i) {
    return i == 0 ? !(w.class_style & 0x200) : bool(w.style & (i == 1 ? 0x10000 : 0x20000));
}

// Surface-local geometry, shared with host cursors. Zero means interior.
constexpr int frame_edge(FrameMetrics m, int width, int height, i64 x, i64 y) {
    if (x < 0 || y < 0 || x >= width || y >= height) return 0;
    const auto right = width - x, bottom = height - y;
    const int b = m.border;
    if (x >= b && right > b && y >= b && bottom > b) return 0;
    if (!m.sizing) return 18; // HTBORDER
    if (y < b) return x < b * 2 ? 13 : right <= b * 2 ? 14 : 12;
    if (bottom <= b) return x < b * 2 ? 16 : right <= b * 2 ? 17 : 15;
    if (x < b) return y < b * 2 ? 13 : bottom <= b * 2 ? 16 : 10;
    return y < b * 2 ? 14 : bottom <= b * 2 ? 17 : 11;
}

// Windows HT* values. Keep the right and bottom edges exclusive like RECT.
inline int frame_hit_test(const WindowInfo& w, int screen_x, int screen_y, FrameMode mode) {
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    const auto x = i64(screen_x) - w.x, y = i64(screen_y) - w.y;
    if (x < 0 || y < 0 || x >= w.width || y >= w.height) return 0;
    const auto right = w.width - x, bottom = w.height - y;
    const int b = m.border;
    // Only the sunken client edge can remain below a maximized caption.
    int offset = m.maximized ? m.caption : 0;
    if (int edge = frame_edge(m, w.width, w.height - offset, x, y - offset)) return edge;
    if (y >= b + m.caption) {
        if (has_menu(w) && y < b + m.caption + menu_bar_extent(w)) return 5;
        int thickness = frame_px(scroll_thickness, w.dpi);
        bool v = (w.style & vertical_scroll) && right <= b + thickness;
        bool h = (w.style & horizontal_scroll) && bottom <= b + thickness;
        if (v && h) return 18;
        return v ? 7 : h ? 6 : 1;
    }
    if (!w.parent) {
        auto c = caption_layout(w, m, mode);
        if (x < c.icon.right) return 3; // HTSYSMENU
        for (int i = 0; i < m.buttons; ++i) {
            auto r = c.buttons[i];
            if (x >= r.left && x < r.right && y >= r.top && y < r.bottom)
                return i == 0 ? 20 : 10 - i;
        }
        return 2;
    }
    if (right <= b + m.buttons * m.button) {
        if (right <= b + m.button) return 20;
        if (right <= b + 2 * m.button) return w.style & 0x10000 ? 9 : 2;
        return w.style & 0x20000 ? 8 : 2;
    }
    return 2; // HTCAPTION
}
}  // namespace nt
