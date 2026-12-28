#pragma once
#include "nt.hpp"

namespace nt::gdi_detail {
constexpr bool transparent_key(u32 pixel, u32 key) { return (pixel & 0xffffff) == key; }

constexpr u32 source_over(u32 src, u32 dst, u32 blend) {
    u32 opacity = (blend >> 16) & 255;
    u32 alpha = src >> 24;
    bool premultiplied = (blend & 0x01000000) && alpha != 255;
    if (!opacity || (premultiplied && !alpha)) return dst;
    // Constant blending interpolates all four bytes in one rounding step.
    // With partial pixel coverage, EngAlphaBlend rounds each term separately.
    u32 rest = 255 - (premultiplied ? (alpha*opacity+127)/255 : opacity);
    u32 result = 0;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        u32 s = ((src >> shift) & 255)*opacity;
        u32 d = ((dst >> shift) & 255)*rest;
        u32 value = premultiplied ? (s+127)/255 + (d+127)/255 : (s+d+127)/255;
        result += value << shift;
    }
    return result;
}

struct GradientRamp {
    // Retain the low COLOR16 bits and floor signed steps before sampling.
    struct Channel {
        i64 start, step;
        Channel(u16 a, u16 b, i64 length) : start(i64(a)<<16) {
            i64 delta = (i64(b)<<16) - start;
            step = (delta < 0 ? delta-length+1 : delta)/length;
        }
        u32 at(i64 offset) const { return (start + step*offset) >> 24; }
    };
    Channel red, green, blue, alpha;
    template<class Vertex>
    GradientRamp(const Vertex& a, const Vertex& b, i64 length)
        : red(a.red,b.red,length), green(a.green,b.green,length),
          blue(a.blue,b.blue,length), alpha(a.alpha,b.alpha,length) {}
    u32 at(i64 offset) const {
        return (alpha.at(offset)<<24) | (red.at(offset)<<16) | (green.at(offset)<<8) | blue.at(offset);
    }
};
}  // namespace nt::gdi_detail
