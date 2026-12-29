#include "display_preview.hpp"
#include <cassert>
#include <numeric>
#include <vector>

using namespace nt;

static void check_mask(int dpi) {
    DisplayPacket p{};
    p.frame_mode = FrameMode::Composited;
    p.style = 0xcf0000;
    p.render_dpi = dpi;
    p.frame_color = 0x204060;
    FrameMask mask;
    int w = frame_px(100, dpi), h = frame_px(70, dpi);
    int l = padded_frame(dpi) - 1, r = w - 1 - l, b = h - 1 - l;
    mask.reset(p, w, h, dpi);
    constexpr u32 paper = 0xffabcdef, stroke = 0xff204060;
    std::vector<u32> row(w), partial(w);
    bool mixed = false;
    for (int y = 0; y < h; ++y) {
        std::fill(row.begin(), row.end(), paper);
        mask.apply(row.data(), y, 0, w);
        std::fill(partial.begin(), partial.end(), paper);
        for (int x = 0; x < w; ++x) mask.apply(partial.data(), y, x, 1);
        assert(row == partial);
        for (int x = 0; x < w; ++x) {
            auto pixel = row[x], alpha = pixel >> 24;
            assert(pixel == row[w - 1 - x]);
            if (x < l || x > r || y > b) assert(pixel == 0);
            if (alpha && alpha != 255) mixed = true;
            for (int i : {0, 8, 16}) assert(((pixel >> i) & 255) <= alpha);
        }
        if (!y || y == b) assert(!row[l] && row[w / 2] == stroke);
        if (y == b - 1) assert(!row[l + 1]); // first client pixel at the bottom corner
        if (y == h / 2) assert(row[l] == stroke && row[l + 1] == paper);
    }
    assert(mixed);
    mask.reset(p, w, h, dpi, true);
    mask.apply(row.data(), 0, 0, w);
    assert(row[l] == stroke);
    mask.reset(p, 1, 1, dpi);
    mask.apply(row.data(), 0, 0, 1);
    assert(row[0] == stroke);
    p.style |= 0x01000000;
    mask.reset(p, w, h, dpi);
    assert(!mask.enabled());
}

int main() {
    DisplayPacket state{};
    state.style = 0x00cf0000;
    // Distinct nonzero texels make skipped, displaced and transparent
    // pixels observable even at the seams of the caption/button strip.
    for (int dpi : {96, 120, 144, 168, 192, 288}) {
        check_mask(dpi);
        auto m = frame_metrics(state.style, state.exstyle, dpi);
        int buttons = m.border + 3 * m.button;
        int bottom = m.border + frame_px(scroll_thickness + 4, dpi) + menu_bar_height(dpi);
        int sw = frame_px(320, dpi), sh = frame_px(180, dpi);
        std::vector<u32> source(sw * sh);
        std::iota(source.begin(), source.end(), 1u);
        for (int dw : {1, sw - 91, sw, sw + 153}) {
            for (int dh : {1, sh - 75, sh, sh + 97}) {
                for (bool shaped : {false, true}) {
                    state.shaped = shaped;
                    auto grid = preview_grid(state, sw, sh, dw, dh, dpi);
                    std::vector<u32> target(dw * dh);
                    preview_copy(grid, source.data(), target.data());
                    for (int y = 0; y < dh; ++y) {
                        for (int x = 0; x < dw; ++x) {
                            u32 p = target[y * dw + x];
                            assert(p && p <= source.size());
                            if (shaped || dw == 1 || dh == 1) {
                                assert(p == source[y * sh / dh * sw + x * sw / dw]);
                            } else if (y < m.border + m.caption && x >= dw - buttons) {
                                assert(p == source[y * sw + sw - (dw - x)]);
                            } else if (y >= dh - m.border && x >= dw - m.border) {
                                assert(p == source[(sh - (dh - y)) * sw + sw - (dw - x)]);
                            } else if (x < std::min(sw, dw) - buttons && y < std::min(sh, dh) - bottom) {
                                assert(p == source[y * sw + x]);
                            }
                        }
                    }
                }
            }
        }
    }
}
