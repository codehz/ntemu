#include <cmath>
#include "gdi.hpp"
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "gdi_region.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace gdi_detail {
u32 save_dc(DC* d) {
    if (!d || d->saved.size() >= 65535) return 0;
    d->saved.push_back({*d->attr,d->image,d->selected,d->mapping});
    return d->saved.size();
}

bool restore_dc(DC* d, i64 level) {
    if (!d || !level) return 0;
    i64 index = level < 0 ? i64(d->saved.size()) + level : level - 1;
    if (index < 0 || index >= i64(d->saved.size())) return 0;
    auto& s = d->saved[index];
    *d->attr = s.attr;
    d->selected = s.selected;
    d->image = s.image;
    d->mapping = std::move(s.mapping);
    d->saved.resize(index);
    // The system clip belongs to the surface/paint transaction, not the app.
    if (!d->target && !d->screen) {
        auto image = lookup_bitmap(d->image);
        d->clip = {0,0,image->width,image->height};
    }
    return 1;
}

namespace {
NTSYS(NtGdiSaveDC) {
    auto guard = lock_gdi();
    return save_dc(lookup_dc(c.arg(0)));
}

NTSYS(NtGdiRestoreDC) {
    auto guard = lock_gdi();
    return restore_dc(lookup_dc(c.arg(0)), i32(c.arg32(1)));
}

// GDI32 writes origins and extents directly into the decoded DC_ATTR.
void adjust_isotropic(Attr& a) {
    if (a.mapping != 7 || !a.ww || !a.wh || !a.vw || !a.vh) return;
    double x = std::abs(double(a.vw)/a.ww), y = std::abs(double(a.vh)/a.wh);
    auto extent = [](double scale, int window, int viewport) {
        return i32(std::copysign(std::max(1.,std::round(scale*std::abs(double(window)))),viewport));
    };
    if (x > y) a.vw = extent(y,a.ww,a.vw);
    else if (x < y) a.vh = extent(x,a.wh,a.vh);
}
}  // namespace

cairo_matrix_t device_matrix(const DC& d) {
    auto& a = *d.attr;
    adjust_isotropic(a);
    double x = a.ww ? double(a.vw)/a.ww : 0;
    double y = a.wh ? double(a.vh)/a.wh : 0;
    cairo_matrix_t page{x,0,0,y,a.vx-x*a.wx,a.vy-y*a.wy}, result;
    cairo_matrix_multiply(&result,&d.mapping.world,&page);
    return result;
}

std::pair<i64,i64> mapped(const cairo_matrix_t& m, double x, double y) {
    cairo_matrix_transform_point(&m,&x,&y);
    auto coord = [](double v) { return i64(std::clamp(std::round(v),-2147483648.,2147483647.)); };
    return {coord(x),coord(y)};
}

Box mapped_box(const cairo_matrix_t& m, Box b) {
    auto [l,t] = mapped(m,b.l,b.t);
    auto [r,bottom] = mapped(m,b.r,b.b);
    Box result{std::min(l,r),std::min(t,bottom),std::max(l,r),std::max(t,bottom)};
    if (m.xy || m.yx) {
        auto [x,y] = mapped(m,b.l,b.b);
        auto [u,v] = mapped(m,b.r,b.t);
        result = {std::min({result.l,x,u}),std::min({result.t,y,v}),
                  std::max({result.r,x,u}),std::max({result.b,y,v})};
    }
    return result;
}

namespace {
NTSYS(NtGdiGetAndSetDCDword) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto mode = c.arg32(2);
    if (!d || c.arg32(1) != 8 || mode < 1 || mode > 8 || !AddressSpace::get().writable(c.arg(3),4)) return 0;
    auto& a = *d->attr;
    *gp<i32>(c.arg(3)) = std::exchange(a.mapping,mode);
    // Physical modes use logical units per ten inches. MM_TEXT stays 1:1.
    constexpr int units[] = {0,0,2540,25400,1000,10000,14400,2540};
    if (mode == 1) a.ww = a.wh = a.vw = a.vh = 1;
    else if (mode <= 7) {
        a.ww = a.wh = units[mode];
        a.vw = int(d->dpi) * 10;
        a.vh = -a.vw;
    }
    return 1;
}

NTSYS(NtGdiComputeXformCoefficients) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    adjust_isotropic(*d->attr);
    return 1;
}

bool scale_extent(Call& c, bool viewport) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return false;
    auto& a = *d->attr;
    auto& x = viewport ? a.vw : a.ww;
    auto& y = viewport ? a.vh : a.wh;
    if (c.arg(5)) {
        if (!AddressSpace::get().writable(c.arg(5),8)) return false;
        gp<i32>(c.arg(5))[0] = x;
        gp<i32>(c.arg(5))[1] = y;
    }
    if (a.mapping < 7) return true;
    if (!c.arg32(2) || !c.arg32(4)) return false;
    auto nx = i64(x)*i32(c.arg32(1))/i32(c.arg32(2));
    auto ny = i64(y)*i32(c.arg32(3))/i32(c.arg32(4));
    if (!nx || !ny || nx != i32(nx) || ny != i32(ny)) return false;
    x = nx;
    y = ny;
    adjust_isotropic(a);
    return true;
}
NTSYS(NtGdiScaleViewportExtEx) { return scale_extent(c,true); }
NTSYS(NtGdiScaleWindowExtEx) { return scale_extent(c,false); }

struct DcPoint { i32 x,y; };
NTSYS(NtGdiTransformPoints) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto n = c.arg32(3);
    if (!d || n > 0x7fffffff || !AddressSpace::get().readable(c.arg(1),n*sizeof(DcPoint)) ||
        !AddressSpace::get().writable(c.arg(2),n*sizeof(DcPoint))) return 0;
    auto m = device_matrix(*d);
    if (!(c.arg32(4)&1) && cairo_matrix_invert(&m)) return 0;
    auto src = gp<DcPoint>(c.arg(1)), dest = gp<DcPoint>(c.arg(2));
    for (u32 i = 0; i < n; ++i) {
        auto [x,y] = mapped(m,src[i].x,src[i].y);
        dest[i] = {i32(x),i32(y)};
    }
    return 1;
}

struct Xform { float xx,yx,xy,yy,x,y; };
NTSYS(NtGdiModifyWorldTransform) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto mode = c.arg32(2);
    if (!d || d->attr->graphics != 2 || mode < 1 || mode > 4) return 0;
    auto& world = d->mapping.world;
    cairo_matrix_t next{1,0,0,1,0,0};
    if (mode != 1) {
        if (!AddressSpace::get().readable(c.arg(1),sizeof(Xform))) return 0;
        auto v = *gp<Xform>(c.arg(1));
        next = {v.xx,v.yx,v.xy,v.yy,v.x,v.y};
        if (mode == 2) cairo_matrix_multiply(&next,&next,&world);
        if (mode == 3) cairo_matrix_multiply(&next,&world,&next);
        for (double f : {next.xx,next.yx,next.xy,next.yy,next.x0,next.y0})
            if (!std::isfinite(float(f))) return 0;
        auto inverse = next;
        if (cairo_matrix_invert(&inverse)) return 0;
    }
    world = next;
    return 1;
}

NTSYS(NtGdiGetTransform) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d || !AddressSpace::get().writable(c.arg(2),sizeof(Xform))) return 0;
    auto m = device_matrix(*d);
    switch (c.arg32(1)) {
        case 0x203: m = d->mapping.world; break;
        case 0x204: break;
        case 0x304: {
            m = d->mapping.world;
            if (cairo_matrix_invert(&m)) return 0;
            auto full = device_matrix(*d);
            cairo_matrix_multiply(&m,&m,&full);
            break;
        }
        case 0x402: if (cairo_matrix_invert(&m)) return 0; break;
        default: return 0;
    }
    *gp<Xform>(c.arg(2)) = {float(m.xx),float(m.yx),float(m.xy),float(m.yy),float(m.x0),float(m.y0)};
    return 1;
}
}  // namespace

bool dc_visible(const DC& d, i64 x, i64 y) {
    if (x < d.clip.l || x >= d.clip.r || y < d.clip.t || y >= d.clip.b) return false;
    auto mask = d.mask();
    if (!mask) return true;
    for (auto r : *mask)
        if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) return true;
    return false;
}

namespace {
NTSYS(NtGdiPtVisible) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    auto [x,y] = mapped(device_matrix(*d),i32(c.arg32(1)),i32(c.arg32(2)));
    return dc_visible(*d,x,y);
}

NTSYS(NtGdiRectVisible) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d || !AddressSpace::get().readable(c.arg(1),sizeof(WindowRect))) return 0;
    auto r = *gp<WindowRect>(c.arg(1));
    auto b = mapped_box(device_matrix(*d),{r.left,r.top,r.right,r.bottom}).intersect(d->clip);
    if (b.empty()) return 0;
    auto mask = d->mask();
    if (!mask) return 1;
    for (auto v : *mask) if (!b.intersect({v.left,v.top,v.right,v.bottom}).empty()) return 1;
    return 0;
}

Region box_region(Box b) {
    if (b.empty()) return {};
    return {{i32(b.l),i32(b.t),i32(b.r),i32(b.b)}};
}

u32 clip_bounds(const DC& d, Box& bounds) {
    bounds = d.clip;
    if (bounds.empty()) return 1;
    auto mask = d.mask();
    if (!mask) return 2;
    Region visible;
    if (!combine_regions(visible,*mask,box_region(d.clip),1)) return 0;
    if (visible.empty()) return 1;
    auto v = visible.front();
    bounds = {v.left,v.top,v.right,v.bottom};
    for (auto r : visible) {
        bounds.l = std::min(bounds.l,i64(r.left));
        bounds.r = std::max(bounds.r,i64(r.right));
        bounds.b = std::max(bounds.b,i64(r.bottom));
    }
    return complexity(visible);
}

NTSYS(NtGdiGetAppClipBox) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d || !AddressSpace::get().writable(c.arg(1),sizeof(WindowRect))) return 0;
    Box b;
    auto type = clip_bounds(*d,b);
    auto m = device_matrix(*d);
    if (!type || cairo_matrix_invert(&m)) return 0;
    b = type == 1 ? Box{} : mapped_box(m,b);
    *gp<WindowRect>(c.arg(1)) = {i32(b.l),i32(b.t),i32(b.r),i32(b.b)};
    return type;
}

u32 apply_clip(DC& d, const Region* r, u32 mode) {
    auto& app = d.mapping.clip;
    Region combined;
    if (mode != 5) {
        if (!mode || mode > 4 || !r) return shape_error(87);
        if (!combine_regions(combined, app ? *app : box_region(d.clip), *r, mode)) return shape_error(8);
        r = &combined;
    }
    if (r && d.system_region && !combine_regions(d.mapping.intersection, *d.system_region, *r, 1))
        return shape_error(8);
    if (!r) app.reset();
    else if (mode == 5) app = *r;
    else app = std::move(combined);
    Box b;
    return clip_bounds(d,b);
}

NTSYS(NtGdiExtSelectClipRgn) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    WindowReply storage;
    auto r = c.arg(1) ? source_region(c.arg32(1),storage) : nullptr;
    if (!d || (c.arg(1) && !r)) return shape_error(6);
    return apply_clip(*d,r,c.arg32(2));
}

u32 clip_rectangle(Call& c, u32 mode) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return shape_error(6);
    auto b = mapped_box(device_matrix(*d),{i32(c.arg32(1)),i32(c.arg32(2)),i32(c.arg32(3)),i32(c.arg32(4))});
    Region r;
    if (!set_rect(r,b.l,b.t,b.r,b.b)) return shape_error(87);
    return apply_clip(*d,&r,mode);
}
NTSYS(NtGdiIntersectClipRect) { return clip_rectangle(c,1); }
NTSYS(NtGdiExcludeClipRect) { return clip_rectangle(c,4); }

NTSYS(NtGdiOffsetClipRgn) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return shape_error(6);
    if (auto& clip = d->mapping.clip) {
        auto m = device_matrix(*d);
        m.x0 = m.y0 = 0;
        auto [x,y] = mapped(m,i32(c.arg32(1)),i32(c.arg32(2)));
        for (auto r : *clip)
            if (r.left+x < -0x4000000 || r.top+y < -0x4000000 || r.right+x >= 0x4000000 || r.bottom+y >= 0x4000000)
                return shape_error(87);
        Region shifted = *clip;
        for (auto& r : shifted) {
            r.left += x;
            r.right += x;
            r.top += y;
            r.bottom += y;
        }
        return apply_clip(*d, &shifted, 5);
    }
    Box b;
    return clip_bounds(*d,b);
}

NTSYS(NtGdiGetRandomRgn) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto dest = lookup_region(c.arg(1));
    if (!d || !dest) return invalid;
    switch (c.arg32(2)) {
        case 1: case 3:
            if (!d->mapping.clip) return 0;
            dest->rects = *d->mapping.clip;
            break;
        case 4:
            if (d->system_region) {
                if (!combine_regions(dest->rects, *d->system_region, box_region(d->clip), 1)) return 0;
                for (auto& r : dest->rects) {
                    r.left += d->screen_x;
                    r.right += d->screen_x;
                    r.top += d->screen_y;
                    r.bottom += d->screen_y;
                }
            } else dest->rects = box_region(d->clip.shift(d->screen_x, d->screen_y));
            break;
        default: return 0;
    }
    publish_region(*dest);
    return 1;
}

NTSYS(NtGdiSetBrushOrg) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    if (c.arg(3)) {
        if (!AddressSpace::get().writable(c.arg(3),sizeof(DcPoint))) return 0;
        *gp<DcPoint>(c.arg(3)) = {d->attr->brush_x,d->attr->brush_y};
    }
    d->attr->brush_x = i32(c.arg32(1));
    d->attr->brush_y = i32(c.arg32(2));
    return 1;
}

NTSYS(NtGdiGetDCPoint) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d || c.arg32(1) != 0x60 || !AddressSpace::get().writable(c.arg(2),sizeof(DcPoint))) return 0;
    *gp<DcPoint>(c.arg(2)) = {i32(d->screen_x), i32(d->screen_y)};
    return 1;
}
}  // namespace
}  // namespace gdi_detail

u64 acquire_region_dc(u64 hwnd, u32 region, u32 flags) {
    using namespace gdi_detail;
    constexpr u32 exclude = 0x40, intersect = 0x80, keep = 0x40000; // DCX_NODELETERGN
    if ((flags & (exclude | intersect)) == (exclude | intersect)) return shape_error(87);
    auto h = acquire_dc(hwnd, flags & 1);
    if (!h) return 0;
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    WindowReply storage;
    auto source = region ? source_region(region, storage) : nullptr;
    if (region && !source) {
        remove_object(u32(h));
        return shape_error(6);
    }
    // GetDCEx regions use screen coordinates, including for a client DC.
    Region local;
    if (source) {
        for (auto r : *source) {
            auto b = Box{r.left, r.top, r.right, r.bottom}.shift(-d->screen_x, -d->screen_y).intersect(d->clip);
            if (!b.empty()) local.push_back({i32(b.l), i32(b.t), i32(b.r), i32(b.b)});
        }
    }
    if ((flags & exclude) && !combine_regions(local, box_region(d->clip), local, 4)) {
        remove_object(u32(h));
        return shape_error(8);
    }
    if (local.empty()) d->clip = {};
    else if (local.size() == 1) {
        auto r = local.front();
        d->clip = {r.left, r.top, r.right, r.bottom};
    } else d->intersect_system_region(std::make_shared<Region>(std::move(local)));
    if (!(flags & keep) && lookup_region(region)) d->owned_region = region;
    return h;
}
}  // namespace nt
