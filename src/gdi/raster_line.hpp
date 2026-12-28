#pragma once
#include <algorithm>
#include <cstdlib>
#include "nt.hpp"

namespace nt::gdi_detail {
// Integer cosmetic COPYPEN: include the first point, exclude the last.
// Clip on the major axis before stepping, without changing the line phase.
template<class Plot>
void cosmetic_line(i64 x, i64 y, i64 end_x, i64 end_y,
                   i64 left, i64 top, i64 right, i64 bottom, Plot plot) {
    bool steep = std::abs(end_y-y) > std::abs(end_x-x);
    if (steep) {
        std::swap(x,y);
        std::swap(end_x,end_y);
        std::swap(left,top);
        std::swap(right,bottom);
    }
    if (x == end_x) return;
    i64 major = std::abs(end_x-x), minor = std::abs(end_y-y);
    i64 first = std::max(left,std::min(x,end_x)+(x>end_x));
    i64 limit = std::min(right,std::max(x,end_x)+(x>end_x));
    // Half-pixel ties go to the smaller device coordinate. Coordinates are
    // signed 32-bit, so their differences multiply in unsigned 64 bits.
    i64 bias = (major-(end_y>y))/2;
    for (i64 i = first; i < limit; ++i) {
        i64 delta = (u64(std::abs(i-x))*minor+bias)/major;
        i64 j = end_y < y ? y-delta : y+delta;
        if (j >= top && j < bottom) plot(steep ? j : i,steep ? i : j);
    }
}
}  // namespace nt::gdi_detail
