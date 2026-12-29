#include "display_preview.hpp"
#include <cassert>
#include <numeric>
#include <vector>

using namespace nt;

int main() {
    DisplayPacket state{};
    state.style = 0x00cf0000;
    // Distinct nonzero texels make skipped, displaced and transparent
    // pixels observable even at the seams of the caption/button strip.
    for (int dpi : {96, 120, 144, 168, 192, 288}) {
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
