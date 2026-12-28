#pragma once

#include "nt.hpp"

namespace nt {
struct LogFont {
    i32 height, width, escapement, orientation, weight;
    u8 italic, underline, strike, charset, precision, clip, quality, pitch;
    char16_t face[32];
};
struct TextMetric {
    i32 height, ascent, descent, internal, external, average, maximum, weight, overhang, xdpi, ydpi;
    char16_t first, last, replacement, space;
    u8 italic, underline, strike, pitch, charset, padding[3];
};
static_assert(sizeof(LogFont) == 92 && sizeof(TextMetric) == 60);
}  // namespace nt
