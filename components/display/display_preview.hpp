#pragma once
#include "display.hpp"
#include "frame_geometry.hpp"
#include "display_frame.hpp"
#include <cstring>

namespace nt {
// Premultiplied pixels occupy the whole layered bitmap or just the upper
// corner squares of a themed frame. Ordinary GDI pixels are XRGB.
inline int alpha_extent(const DisplayPacket& state, const DisplayPacket& pixels) {
    if (pixels.flags & DisplayPacket::LayeredAlpha) return std::max(pixels.width, pixels.height);
    if (!(pixels.flags & DisplayPacket::CaptionAlpha) || (state.style & 0x21000000) ||
        !standard_outline(state.exstyle, state.layer_flags, state.shaped)) return 0;
    auto m = frame_metrics(state.style, state.exstyle, pixels.render_dpi);
    return m.caption && pixels.width > 2*m.border && pixels.height >= m.border + m.caption ? m.border : 0;
}

// Native Wayland buffers can gain or lose pixels in the round trip through
// logical units. Keep the trailing frame intact, including at least the
// outermost pixel for client-drawn outlines. Absorb rounding just inside
// that edge. A one-pixel source has no interior sample to extend.
struct BufferAxis {
    int src, dst, tail;
    bool native;

    BufferAxis(int from, int to, bool aligned, int border)
        : src(from), dst(to), tail(border > 0 && border < std::min(from, to) ? border : int(from > 1)),
          native(aligned) {}

    int direct() const { return src == dst ? src : std::min(src, dst) - tail; }
    int edge(int n) const {
        if (!native) return (int64_t(n) * dst + src - 1) / src;
        return n >= src - tail ? n + (dst - src) : std::min(n, dst - tail);
    }
    int sample(int n) const {
        if (!native) return int64_t(n) * src / dst;
        return n >= dst - tail ? n + (src - dst) : std::min(n, src - tail - 1);
    }
};

// Source coordinates always refer to a real frame, never to a previous preview.
// Keep the caption buttons anchored independently of the client right edge.
struct PreviewGrid {
    int sx[4], sy[4], dx[4], dy[4];
    bool partitioned;
    int caption, buttons;
};

inline PreviewGrid preview_grid(const DisplayPacket& state, int sw, int sh, int dw, int dh, int dpi) {
    auto m = frame_metrics(state.style, state.exstyle, dpi);
    // Scrollbars, sunken child edges and status bars need not be part of
    // the top-level style. Never stretch their outermost pixel across the
    // document. Keep a control-sized strip attached to each trailing edge.
    int right = m.border + frame_px(scroll_thickness + 4, dpi);
    int bottom = right + menu_bar_height(dpi);
    int caption = m.border + m.caption;
    int buttons = m.border + m.buttons * (state.frame_mode == FrameMode::Composited ?
                  caption_button_width(m, state.exstyle, dpi, state.frame_mode) : m.button);
    bool standard = m.sizing && m.caption && !temporary(state.role) &&
                    standard_outline(state.exstyle, state.layer_flags, state.shaped) &&
                    std::min(sw, dw) > m.border + std::max(right, buttons) &&
                    std::min(sh, dh) > caption + bottom;
    // Extend the innermost edge texel on growth and crop on shrink.
    int x = std::min(sw, dw) - right - 1, y = std::min(sh, dh) - bottom - 1;
    return {{0, x, sw - right, sw}, {0, y, sh - bottom, sh},
            {0, x, dw - right, dw}, {0, y, dh - bottom, dh}, standard, caption, buttons};
}

inline void preview_tiles(const PreviewGrid& g, auto emit) {
    int sw = g.sx[3], sh = g.sy[3], dw = g.dx[3], dh = g.dy[3];
    if (!g.partitioned || (sw == dw && sh == dh)) {
        emit(0, 0, sw, sh, 0, 0, dw, dh);
        return;
    }
    int x = std::min(sw, dw) - g.buttons - 1;
    if (sw != dw) {
        emit(0, 0, x, g.caption, 0, 0, x, g.caption);
        emit(x, 0, sw - g.buttons - x, g.caption, x, 0, dw - g.buttons - x, g.caption);
        emit(sw - g.buttons, 0, g.buttons, g.caption, dw - g.buttons, 0, g.buttons, g.caption);
    }
    for (int j = 0; j < 3; ++j) {
        int sy = j || sw == dw ? g.sy[j] : g.caption;
        int dy = j || sw == dw ? g.dy[j] : g.caption;
        int h = g.dy[j + 1] - dy;
        if (!h) continue;
        for (int i = 0; i < 3; ++i)
            emit(g.sx[i], sy, g.sx[i + 1] - g.sx[i], g.sy[j + 1] - sy,
                 g.dx[i], dy, g.dx[i + 1] - g.dx[i], h);
    }
}

inline void preview_copy(const PreviewGrid& g, const u32* src, u32* dst) {
    preview_tiles(g, [&](int sx, int sy, int sw, int sh, int dx, int dy, int dw, int dh) {
        for (int y = 0; y < dh; ++y) {
            auto row = src + (sy + i64(y) * sh / dh) * g.sx[3] + sx;
            auto out = dst + size_t(dy + y) * g.dx[3] + dx;
            if (sw == dw) std::memcpy(out, row, dw * sizeof(u32));
            else if (sw == 1) std::fill_n(out, dw, *row);
            else for (int x = 0; x < dw; ++x) out[x] = row[i64(x) * sw / dw];
        }
    });
}
} // namespace nt
