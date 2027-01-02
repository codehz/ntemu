#pragma once
#include "display.hpp"
#include "frame_geometry.hpp"

namespace nt {
// For a virtualized 96-DPI window, map the client boundary before
// subtracting the stroke. Recomputing the fixed sizing metrics at the
// screen DPI would leave an extra strip around the scaled client.
inline int pixel_margin(const DisplayPacket& p, int dpi) {
    int inset = frame_margin(p.style, p.exstyle, p.render_dpi);
    if (!inset) return 0;
    int border = inset + frame_px(1, p.render_dpi);
    return std::max(0, int((i64(border) * dpi + p.render_dpi / 2) / p.render_dpi) - frame_px(1, dpi));
}

// Scale premultiplied channels after the caret and outline have been applied.
constexpr u32 fade_pixel(u32 pixel, u32 alpha) {
    auto pair = [alpha](u32 v) {
        u32 x = (v & 0x00ff00ff) * alpha + 0x00800080;
        return ((x + ((x >> 8) & 0x00ff00ff)) >> 8) & 0x00ff00ff;
    };
    return pair(pixel) | (pair(pixel >> 8) << 8);
}

// Final presentation only. Never write an outline into the shared XRGB
// surface: a child, caret or GetDC painter can update even the last row.
class FrameMask {
    struct Coverage { u8 outer, inner; };
    std::vector<Coverage> corner;
    int radius = 0, thickness = 0, left = 0, right = 0, bottom = 0;
    u32 stroke = 0;
    bool visible = false;

    // Concentric arcs: the ring and interior contribute independently to
    // premultiplied output. Cache one quadrant independent of color.
    void prepare(int r, int width) {
        if (radius == r && thickness == width) return;
        thickness = width;
        int inner_radius = std::max(0, r - thickness);
        radius = r;
        corner.resize(r * r);
        for (int y = 0; y < r; ++y) {
            for (int x = 0; x < r; ++x) {
                int outer = 0, inner = 0;
                for (int j = 1; j < 16; j += 2) {
                    int dy = 16 * (r - y) - j;
                    for (int i = 1; i < 16; i += 2) {
                        int dx = 16 * (r - x) - i, d = dx * dx + dy * dy;
                        outer += d <= 256 * r * r;
                        inner += d <= 256 * inner_radius * inner_radius;
                    }
                }
                corner[y * r + x] = {u8(outer), u8(inner)};
            }
        }
    }
    u32 blend(u32 src, Coverage c) const {
        if (!c.outer) return 0;
        if (c.inner == 64) return src;
        auto channel = [&](int shift) {
            u32 a = (src >> shift) & 255, b = (stroke >> shift) & 255;
            return ((a * c.inner + b * (c.outer - c.inner) + 32) / 64) << shift;
        };
        return channel(24) | channel(16) | channel(8) | channel(0);
    }
public:
    bool enabled() const { return visible; }
    void reset(const DisplayPacket& p, int w, int h, int dpi, bool square = false) {
        visible = p.frame_mode == FrameMode::Composited && !(p.style & 0x21000000);
        if (!visible) return;
        left = std::min({pixel_margin(p, dpi), (w - 1) / 2, h - 1});
        right = w - left;
        bottom = h - left;
        u32 color = p.frame_color;
        if (square) color |= 0xff000000u; // tiled: SNAPPED_BORDER_COLOR
        u32 alpha = color >> 24;
        auto premul = [&](int shift) { return ((((color >> shift) & 255) * alpha + 127) / 255) << shift; };
        stroke = (alpha << 24) | premul(16) | premul(8) | premul(0);
        int r = frame_px(p.role == WindowRole::Menu ? 4 : 8, dpi);
        prepare(square ? 0 : std::min({r, (right - left) / 2, bottom / 2}), frame_px(1, dpi));
    }

    // The caller has already made each damaged span opaque and inverted
    // the caret. Leave interior spans alone, including their endpoints.
    void apply(u32* row, int y, int x, int count) const {
        int end = x + count;
        if (y >= bottom || end <= left || x >= right) {
            std::fill(row + x, row + end, 0);
            return;
        }
        if (x < left) {
            std::fill(row + x, row + left, 0);
            x = left;
        }
        if (end > right) {
            std::fill(row + right, row + end, 0);
            end = right;
        }
        int dy = std::min(y, bottom - 1 - y);
        if (dy < radius) {
            auto samples = corner.data() + dy * radius;
            for (int i = x; i < std::min(end, left + radius); ++i)
                row[i] = blend(row[i], samples[i - left]);
            for (int i = std::max(x, right - radius); i < end; ++i)
                row[i] = blend(row[i], samples[right - 1 - i]);
            x = std::max(x, left + radius);
            end = std::min(end, right - radius);
        }
        if (x >= end) return;
        if (dy < thickness) std::fill(row + x, row + end, stroke);
        else if (dy >= radius) {
            if (x < left + thickness) std::fill(row + x, row + std::min(end, left + thickness), stroke);
            if (end > right - thickness) std::fill(row + std::max(x, right - thickness), row + end, stroke);
        }
    }
};
} // namespace nt
