#include <algorithm>
#include "gdi_raster.hpp"
#include "raster_effects.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
struct GradientVertex {
    i32 x, y;
    u16 red, green, blue, alpha;
};
struct GradientRect { u32 first, last; };
}

NTSYS(NtGdiGradientFill) {
    using namespace gdi_detail;
    u32 count = c.arg32(2), rectangles = c.arg32(4), mode = c.arg32(5);
    auto& vm = AddressSpace::get();
    if (mode > 1 || !count || !rectangles ||
        !vm.readable(c.arg(1),count*sizeof(GradientVertex)) ||
        !vm.readable(c.arg(3),rectangles*sizeof(GradientRect))) return 0;
    auto guard = lock_gdi();
    auto dc = lookup_dc(c.arg(0));
    if (!dc) return 0;
    Raster out(*dc);
    auto vertices = gp<const GradientVertex>(c.arg(1));
    auto mesh = gp<const GradientRect>(c.arg(3));
    for (u32 i = 0; i < rectangles; ++i) {
        auto [first,last] = mesh[i];
        if (first >= count || last >= count) return 0;
        auto a = vertices[first], b = vertices[last];
        auto [x0,y0] = out.map(a.x,a.y);
        auto [x1,y1] = out.map(b.x,b.y);
        Box bounds{std::min(x0,x1),std::min(y0,y1),std::max(x0,x1),std::max(y0,y1)};
        Box clip = bounds.intersect(dc->clip);
        if (clip.empty()) continue;
        if (mode ? y0 > y1 : x0 > x1) std::swap(a,b);
        GradientRamp ramp(a,b,mode ? bounds.b-bounds.t : bounds.r-bounds.l);
        for (i64 y = clip.t; y < clip.b; ++y) {
            u32 color = mode ? ramp.at(y-bounds.t) : 0;
            for (i64 x = clip.l; x < clip.r; ++x)
                if (out.visible(x,y)) *out.at(x,y) = mode ? color : ramp.at(x-bounds.l);
        }
        out.damage(clip);
    }
    return 1;
}
}  // namespace nt
