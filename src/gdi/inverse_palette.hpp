#pragma once
#include "nt.hpp"
#include <array>

namespace nt::gdi_detail {
struct InversePalette {
    std::array<u8,32768> cells;

    // PALETTEENTRY order: red in the low byte, flags ignored.
    bool build(const u32* colors, u32 count) {
        if (!count || count > 256) return false;
        if (count == 1) {
            cells.fill(0);
            return true;
        }
        std::array<u32,32768> best;
        for (u32 i = 0; i < count; ++i) {
            int red = u8(colors[i]), green = u8(colors[i] >> 8), blue = u8(colors[i] >> 16);
            // 26100.9444 stops at the first empty slice after a hit. A
            // discrete Voronoi region can have gaps, so exhaustive nearest
            // color search gives different results. Each red direction
            // starts afresh at green/8, then tracks the first winning row.
            bool hit = false;
            for (int step : {1,-1}) {
                int pivot = green/8;
                for (int r = red/8 - (step < 0); r >= 0 && r < 32; r += step) {
                    bool plane = false;
                    u32 dr = distance(r,red);
                    for (int stride : {1,-1}) {
                        int start = blue/8;
                        for (int g = pivot - (stride < 0); g >= 0 && g < 32; g += stride) {
                            u32 rg = dr + distance(g,green);
                            int row = (r*32 + g)*32;
                            bool won = false;
                            // Follow the previous row's first hit.
                            for (int dir : {1,-1}) {
                                for (int b = start - (dir < 0); b >= 0 && b < 32; b += dir) {
                                    u32 d = rg + distance(b,blue);
                                    if (i && d >= best[row+b]) {
                                        if (won) break;
                                        continue; // earlier entry wins ties
                                    }
                                    if (!won) start = b;
                                    best[row+b] = d;
                                    cells[row+b] = u8(i);
                                    won = true;
                                }
                            }
                            if (won && !plane) pivot = g;
                            if (!won && plane) break;
                            plane |= won;
                        }
                    }
                    if (!plane && hit) break;
                    hit |= plane;
                }
            }
        }
        return true;
    }

    u8 lookup(u32 xrgb) const {
        return cells[((xrgb >> 9) & 0x7c00) | ((xrgb >> 6) & 0x3e0) | ((xrgb >> 3) & 31)];
    }

private:
    static constexpr u32 distance(int bin, int channel) {
        int delta = 8*bin + 4 - channel;
        return delta*delta;
    }
};
} // namespace nt::gdi_detail
