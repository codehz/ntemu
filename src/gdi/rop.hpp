#pragma once
#include "nt.hpp"

namespace nt::gdi_detail {
// Truth-table index is P:S:D. A variable is unused iff toggling it
// leaves every pair of corresponding output bits identical.
constexpr bool uses_source(u8 r) { return (r ^ (r >> 2)) & 0x33; }
constexpr bool uses_pattern(u8 r) { return (r ^ (r >> 4)) & 0x0f; }

constexpr u32 rop3(u8 r, u32 p, u32 s, u32 d) {
    switch (r) {
        case 0xcc: return s;
        case 0xf0: return p;
        case 0xaa: return d;
        case 0x66: return s ^ d;
        case 0x5a: return p ^ d;
        case 0x88: return s & d;
        case 0xee: return s | d;
    }
    // Evaluate all 32 bit planes together, selecting D, then S, then P.
    auto pair = [d](unsigned bits) { return ((0u-(bits&1)) & ~d) | ((0u-((bits>>1)&1)) & d); };
    auto half = [&](unsigned bits) { return (pair(bits) & ~s) | (pair(bits>>2) & s); };
    return (half(r) & ~p) | (half(r>>4) & p);
}

// Cairo RGB24 may set the unused high byte even for black glyphs. Only
// the RGB channels contribute to a monochrome DDB's single bit.
constexpr bool mono_bit(u32 pixel) { return (pixel & 0xffffff) != 0; }

struct RasterBrush {
    u32 solid = 0;
    const u32* pixels = nullptr;
    int width = 0, height = 0;
    bool mono = false;
    u32 text = 0, background = 0;

    u32 sample(i64 x, i64 y) const {
        if (!pixels) return solid;
        x %= width;
        y %= height;
        if (x < 0) x += width;
        if (y < 0) y += height;
        u32 v = pixels[y*width+x];
        return mono ? (mono_bit(v) ? background : text) : v;
    }
};

// EngBitBlt order: low byte for set mask bits, high byte for clear bits.
struct RasterOp {
    u8 foreground, background;
    RasterBrush brush{};
    bool needs_source() const { return uses_source(foreground) || uses_source(background); }
    bool needs_pattern() const { return uses_pattern(foreground) || uses_pattern(background); }
    u32 apply(i64 x, i64 y, u32 s, u32 d, bool set = true) const {
        u8 r = set ? foreground : background;
        return rop3(r,uses_pattern(r) ? brush.sample(x,y) : 0,s,d);
    }
};
}  // namespace nt::gdi_detail
