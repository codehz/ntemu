#pragma once
#include <cstring>
#include "nt.hpp"

namespace nt::gdi_detail {
// Rows are in device order. The caller validates the masks and row bounds.
struct PixelFormat {
    unsigned depth;
    bool rgb565 = false;
    const u8* palette = nullptr; // RGBQUAD, not COLORREF
    unsigned colors = 0;

    static unsigned index(const u8* row, unsigned x, unsigned bits) {
        return (row[x*bits/8] >> (8-bits-x*bits%8)) & ((1u<<bits)-1);
    }

    u32 read(const u8* row, unsigned x) const {
        u32 v = 0;
        if (depth <= 8) {
            unsigned i = index(row,x,depth);
            if (i < colors) std::memcpy(&v,palette+i*4,3);
            return v;
        }
        unsigned bytes = depth/8;
        std::memcpy(&v,row+x*bytes,bytes);
        if (depth != 16) return v;
        auto expand5 = [](u32 c) { return (c<<3) | (c>>2); };
        u32 r = (v >> (rgb565 ? 11 : 10)) & 31;
        u32 g = (v >> 5) & (rgb565 ? 63 : 31);
        g = rgb565 ? (g<<2) | (g>>4) : expand5(g);
        return (expand5(r)<<16) | (g<<8) | expand5(v&31);
    }

    // Direct-color outputs only. Preserve the fourth byte only for 32bpp.
    void write(u8* row, unsigned x, u32 v) const {
        if (depth == 16) {
            u32 r = (v >> 19) & 31, b = (v >> 3) & 31;
            u32 g = (v >> (rgb565 ? 10 : 11)) & (rgb565 ? 63 : 31);
            v = (r << (rgb565 ? 11 : 10)) | (g << 5) | b;
        }
        unsigned bytes = depth/8;
        std::memcpy(row+x*bytes,&v,bytes);
    }
};
}  // namespace nt::gdi_detail
