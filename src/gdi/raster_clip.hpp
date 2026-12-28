#pragma once
#include <algorithm>
#include <cstring>
#include "window.hpp"

namespace nt::gdi_detail {
// Imported regions need not be ordered or disjoint. Merge each row before
// drawing: XOR must run once, and a shifted self-copy must not read a span
// that has already been overwritten. DC regions have at most kMaxWindowRects.
struct ScanClip {
    const std::vector<WindowRect>* region;

    template<class Draw>
    void row(i64 y, i64 left, i64 right, bool reverse, Draw draw) const {
        if (!region) return draw(left,right);
        struct Span { i64 l, r; } spans[kMaxWindowRects];
        unsigned n = 0;
        for (auto rect : *region) {
            if (y < rect.top || y >= rect.bottom) continue;
            i64 l = std::max<i64>(left,rect.left), r = std::min<i64>(right,rect.right);
            if (l >= r) continue;
            unsigned i = n++;
            while (i && spans[i-1].l > l) {
                spans[i] = spans[i-1];
                --i;
            }
            spans[i] = {l,r};
        }
        unsigned count = 0;
        for (unsigned i = 0; i < n; ++i) {
            if (count && spans[i].l <= spans[count-1].r)
                spans[count-1].r = std::max(spans[count-1].r,spans[i].r);
            else spans[count++] = spans[i];
        }
        for (unsigned i = 0; i < count; ++i) {
            auto span = spans[reverse ? count-1-i : i];
            draw(span.l,span.r);
        }
    }

    // Both pointers refer to the top-left pixel of the bounded transfer,
    // not the surface. Strides may be negative for bottom-up DIBs.
    void copy(u32* dst, int dst_stride, const u32* src, int src_stride,
              i64 left, i64 top, i64 right, i64 bottom, bool reverse_x, bool reverse_y) const {
        for (i64 i = 0; i < bottom-top; ++i) {
            i64 line = reverse_y ? bottom-top-1-i : i;
            row(top+line,left,right,reverse_x,[&](i64 l, i64 r) {
                std::memmove(dst+line*dst_stride+(l-left),src+line*src_stride+(l-left),(r-l)*sizeof(u32));
            });
        }
    }
};
}  // namespace nt::gdi_detail
