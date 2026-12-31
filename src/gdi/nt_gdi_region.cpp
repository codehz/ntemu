#include "abi/environment.hpp"
#include <algorithm>
#include <array>
#include <cairo/cairo.h>
#include <memory>
#include <utility>
#include "boot.hpp"
#include "user/user_view.hpp"
#include "gdi.hpp"
#include "gdi_dc.hpp"
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "raster_effects.hpp"
#include "gdi_region.hpp"
#include "kernel_client.hpp"
#include "paint_surface.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace gdi_detail {
u64 shape_error(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

u32 complexity(const Region& r) { return r.empty() ? 1 : r.size() == 1 ? 2 : 3; }

namespace {
bool valid_coord(i32 n) { return n >= -0x4000000 && n < 0x4000000; }
}  // namespace

// GDI32 creates a 1x1 handle, then assigns simple and empty rectangles
// directly in its decoded attribute slot. Complex regions live in win32k.
void publish_region(RegionObject& o) {
    auto box = o.rects.empty() ? WindowRect{} : o.rects.front();
    for (auto v : o.rects) {
        box.left = std::min(box.left, v.left);
        box.top = std::min(box.top, v.top);
        box.right = std::max(box.right, v.right);
        box.bottom = std::max(box.bottom, v.bottom);
    }
    *o.region = {0x10, complexity(o.rects), box};
}

namespace {
void sync_region(RegionObject& o) {
    auto& a = *o.region;
    if (!(a.flags & 0x20)) return;
    if (a.complexity == 1) o.rects.clear();
    else if (a.complexity == 2) {
        auto b = a.bounds;
        if (valid_coord(b.left) && valid_coord(b.right) && valid_coord(b.top) && valid_coord(b.bottom) &&
            b.left < b.right && b.top < b.bottom) o.rects.assign(1, b);
    }
    publish_region(o);
}

bool offset_region(Region& rects, i32 dx, i32 dy) {
    for (auto r : rects) {
        if (i64(r.left) + dx < -0x4000000 || i64(r.top) + dy < -0x4000000 ||
            i64(r.right) + dx >= 0x4000000 || i64(r.bottom) + dy >= 0x4000000) return false;
    }
    for (auto& r : rects) {
        r.left += dx;
        r.top += dy;
        r.right += dx;
        r.bottom += dy;
    }
    return true;
}
}  // namespace

// Shared WND shapes use the HWND (including generation) tagged with bit 31.
const Region* source_region(u32 h, WindowReply& storage) {
    if (auto o = lookup_region(h)) {
        sync_region(*o);
        return &o->rects;
    }
    if (!(h & 0x80000000)) return nullptr;
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = h & 0x7fffffff;
    // tagWND.hrgnClip is in screen coordinates. USER32 subtracts the
    // window origin in GetWindowRgn[Box]; the stored shape stays local.
    req.flags = 2; // Lookup with screen origin, including child windows
    storage = client().window(req);
    auto& w = storage.window;
    if (storage.error || !w.shaped || !offset_region(w.region, w.x, w.y)) return nullptr;
    return &w.region;
}

bool set_rect(Region& r, i32 l, i32 t, i32 right, i32 bottom) {
    if (!valid_coord(l) || !valid_coord(t) || !valid_coord(right) || !valid_coord(bottom)) return false;
    r.clear();
    if (l != right && t != bottom)
        r.push_back({std::min(l,right), std::min(t,bottom), std::max(l,right), std::max(t,bottom)});
    return true;
}

namespace {
struct RegionHeader {
    u32 size, type, count, bytes;
    WindowRect bounds;
};

NTSYS(NtGdiGetRegionData) {
    auto guard = lock_gdi();
    WindowReply storage;
    auto region = source_region(c.arg32(0), storage);
    if (!region) return shape_error(6);
    auto bytes = u32(region->size() * sizeof(WindowRect));
    auto size = sizeof(RegionHeader) + bytes;
    if (!c.arg(2)) return size;
    if (c.arg32(1) < size) return shape_error(122);
    if (!AddressSpace::get().writable(c.arg(2), size)) return shape_error(998);
    WindowRect bounds = region->empty() ? WindowRect{} : region->front();
    for (auto v : *region) {
        bounds.left = std::min(bounds.left, v.left);
        bounds.top = std::min(bounds.top, v.top);
        bounds.right = std::max(bounds.right, v.right);
        bounds.bottom = std::max(bounds.bottom, v.bottom);
    }
    auto header = gp<RegionHeader>(c.arg(2));
    *header = {sizeof(RegionHeader), 1, u32(region->size()), bytes, bounds};
    if (bytes) memcpy(header + 1, region->data(), bytes);
    return size;
}

NTSYS(NtGdiCreateRectRgn) {
    RegionObject o;
    if (!set_rect(o.rects, c.arg32(0), c.arg32(1), c.arg32(2), c.arg32(3))) return shape_error(87);
    return create_region(std::move(o));
}

NTSYS(NtGdiExtCreateRegion) {
    auto size = c.arg32(1);
    if (c.arg(0) || size < sizeof(RegionHeader)) return shape_error(87);
    if (!AddressSpace::get().readable(c.arg(2), size)) return shape_error(998);
    auto header = *gp<RegionHeader>(c.arg(2));
    if (header.size != sizeof(header) || header.type != 1 || header.count > kMaxWindowRects ||
        header.count * sizeof(WindowRect) > size - sizeof(header)) return shape_error(87);
    RegionObject o;
    auto data = gp<WindowRect>(c.arg(2) + sizeof(header));
    o.rects.assign(data, data + header.count);
    for (auto r : o.rects) {
        if (!valid_coord(r.left) || !valid_coord(r.top) || !valid_coord(r.right) || !valid_coord(r.bottom) ||
            r.left >= r.right || r.top >= r.bottom) return shape_error(87);
    }
    return create_region(std::move(o));
}

NTSYS(NtGdiOffsetRgn) {
    auto guard = lock_gdi();
    auto o = lookup_region(c.arg(0));
    if (!o) return shape_error(6);
    sync_region(*o);
    if (!offset_region(o->rects, c.arg32(1), c.arg32(2))) return shape_error(87);
    publish_region(*o);
    return complexity(o->rects);
}

NTSYS(NtGdiSetRectRgn) {
    auto guard = lock_gdi();
    auto o = lookup_region(c.arg(0));
    if (!o || !set_rect(o->rects, c.arg32(1), c.arg32(2), c.arg32(3), c.arg32(4))) return 0;
    publish_region(*o);
    return 1;
}

NTSYS(NtGdiGetRgnBox) {
    if (!AddressSpace::get().writable(c.arg(1), sizeof(WindowRect))) return shape_error(998);
    auto guard = lock_gdi();
    WindowReply storage;
    auto r = source_region(c.arg32(0), storage);
    if (!r) return shape_error(6);
    WindowRect b = r->empty() ? WindowRect{} : r->front();
    for (auto v : *r) {
        b.left = std::min(b.left, v.left);
        b.top = std::min(b.top, v.top);
        b.right = std::max(b.right, v.right);
        b.bottom = std::max(b.bottom, v.bottom);
    }
    *gp<WindowRect>(c.arg(1)) = b;
    return complexity(*r);
}

NTSYS(NtGdiPtInRegion) {
    auto guard = lock_gdi();
    WindowReply storage;
    auto r = source_region(c.arg32(0), storage);
    i32 x = c.arg32(1), y = c.arg32(2);
    return r && std::any_of(r->begin(), r->end(), [&](auto v) {
        return v.left <= x && x < v.right && v.top <= y && y < v.bottom;
    });
}
}  // namespace

bool combine_regions(Region& dest, const Region& a, const Region& b, u32 mode) {
    auto convert = [](const Region& src) {
        auto r = cairo_region_create();
        for (auto v : src) {
            cairo_rectangle_int_t rect{v.left, v.top, v.right-v.left, v.bottom-v.top};
            cairo_region_union_rectangle(r, &rect);
        }
        return std::unique_ptr<cairo_region_t, decltype(&cairo_region_destroy)>(r, cairo_region_destroy);
    };
    auto lhs = convert(a), rhs = convert(b);
    constexpr auto ops = std::array{cairo_region_intersect, cairo_region_union, cairo_region_xor, cairo_region_subtract};
    if (ops[mode-1](lhs.get(), rhs.get()) != CAIRO_STATUS_SUCCESS) return false;
    int count = cairo_region_num_rectangles(lhs.get());
    if (count > int(kMaxWindowRects)) return false;
    dest.resize(count);
    for (int i = 0; i < count; ++i) {
        cairo_rectangle_int_t v;
        cairo_region_get_rectangle(lhs.get(), i, &v);
        dest[i] = {v.x, v.y, v.x+v.width, v.y+v.height};
    }
    return true;
}

NTSYS(NtGdiCombineRgn) {
    auto guard = lock_gdi();
    auto dest = lookup_region(c.arg(0));
    WindowReply first, second;
    auto a = source_region(c.arg32(1), first);
    if (!dest || !a) return shape_error(6);
    auto mode = c.arg32(3);
    if (mode == 5) {
        dest->rects = *a;
        publish_region(*dest);
        return complexity(*a);
    }
    if (mode < 1 || mode > 4) return shape_error(87);
    auto b = source_region(c.arg32(2), second);
    if (!b) return shape_error(6);
    if (!combine_regions(dest->rects,*a,*b,mode)) return shape_error(8);
    publish_region(*dest);
    return complexity(dest->rects);
}

NTSYS(NtUserSetWindowRgn) {
    WindowRequest req{WindowOp::SetRegion};
    req.window.hwnd = c.arg(0);
    if (auto h = c.arg(1)) {
        auto guard = lock_gdi();
        auto o = lookup_region(h);
        if (!o) return shape_error(6);
        sync_region(*o);
        // USER32 deletes the input HRGN only after a successful syscall.
        req.window.shaped = true;
        req.window.region = o->rects;
    }
    auto reply = client().window(req);
    if (reply.error) return shape_error(reply.error);
    if (c.arg32(2)) {
        QueueRequest redraw{QueueOp::Invalidate};
        redraw.msg.hwnd = req.window.hwnd;
        redraw.flags = 5; // RDW_INVALIDATE | RDW_ERASE
        client().user_queue(redraw);
    }
    return 1;
}

NTSYS(NtUserGetWindowRgnEx) {
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = c.arg(0);
    auto reply = client().window(req);
    if (reply.error) return shape_error(reply.error);
    if (!reply.window.shaped) return 0;
    auto guard = lock_gdi();
    auto o = lookup_region(c.arg(1));
    if (!o) return shape_error(6);
    o->rects = std::move(reply.window.region);
    return complexity(o->rects);
}

NTSYS(NtUserSetLayeredWindowAttributes) {
    WindowRequest req{WindowOp::SetLayered};
    req.window.hwnd = c.arg(0);
    req.window.color_key = c.arg32(1);
    req.window.alpha = u8(c.arg32(2));
    req.window.layer_flags = c.arg32(3);
    auto reply = client().window(req);
    return reply.error ? shape_error(reply.error) : 1;
}

NTSYS(NtUserGetLayeredWindowAttributes) {
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = c.arg(0);
    auto reply = client().window(req);
    if (reply.error) return shape_error(reply.error);
    const auto& w = reply.window;
    if (!w.layer_flags) return shape_error(87);
    auto& vm = AddressSpace::get();
    auto key = c.arg(1), alpha = c.arg(2), flags = c.arg(3);
    if ((key && !vm.writable(key, 4)) || (alpha && !vm.writable(alpha, 1)) ||
        (flags && !vm.writable(flags, 4))) return shape_error(998);
    if (key) *gp<u32>(key) = w.color_key;
    if (alpha) *gp<u8>(alpha) = w.alpha;
    if (flags) *gp<u32>(flags) = w.layer_flags;
    return 1;
}

NTSYS(NtUserUpdateLayeredWindow) {
    auto& vm = AddressSpace::get();
    const u64 hwnd = c.arg(0), dst = c.arg(2), size = c.arg(3);
    const u64 src = c.arg(4), origin = c.arg(5), blend = c.arg(7);
    if ((dst && !vm.readable(dst, 8)) || (size && !vm.readable(size, 8)) ||
        (origin && !vm.readable(origin, 8)) || (blend && !vm.readable(blend, 4))) return shape_error(998);

    WindowRequest lookup{WindowOp::Lookup};
    lookup.window.hwnd = hwnd;
    auto window = client().window(lookup);
    if (window.error) return shape_error(window.error);
    const auto& w = window.window;
    if (w.parent || !(w.exstyle & 0x80000) || w.layer_flags) return shape_error(87);
    if (auto dest_dc = c.arg(1)) {
        auto guard = lock_gdi();
        if (!lookup_dc(dest_dc)) return shape_error(6);
    }

    i32 x = w.x, y = w.y, width = w.width, height = w.height;
    if (dst) { auto p = gp<i32>(dst); x = p[0]; y = p[1]; }
    if (size) {
        auto p = gp<i32>(size);
        width = p[0];
        height = p[1];
    }
    auto position = [&]() -> u32 {
        if (x == w.x && y == w.y && width == w.width && height == w.height) return 0;
        WindowRequest req{WindowOp::Position};
        req.window.hwnd = hwnd;
        req.window.x = x;
        req.window.y = y;
        req.window.width = width;
        req.window.height = height;
        req.window.style = w.style;
        req.window.exstyle = w.exstyle;
        req.flags = 4 | 0x10; // SWP_NOZORDER | SWP_NOACTIVATE
        return client().window(req).error;
    };

    // A move-only call retains the existing backing store.
    if (!src) {
        if (!dst || width != w.width || height != w.height) return shape_error(87);
        auto error = position();
        return error ? shape_error(error) : 1;
    }
    if (c.arg32(8) != 2 || !blend || width <= 0 || height <= 0 || i64(width) * height > (1ll << 26))
        return shape_error(87); // ULW_ALPHA
    const auto mode = *gp<u32>(blend);
    if (mode & 0xfe00ffff) return shape_error(87); // AC_SRC_OVER, optional AC_SRC_ALPHA
    i32 ox = 0, oy = 0;
    if (origin) { auto p = gp<i32>(origin); ox = p[0]; oy = p[1]; }
    std::shared_ptr<Surface> target;
    {
        auto guard = lock_gdi();
        auto dc = lookup_dc(src);
        if (!dc || dc->target || dc->screen) return shape_error(6);
        Raster in(*dc);
        auto [sx, sy] = in.map(ox, oy);
        if (sx < 0 || sy < 0 || sx > in.width - width || sy > in.height - height) return shape_error(87);
        if (auto error = position()) return shape_error(error);
        target = surface(hwnd);
        if (!target || target->width != width || target->height != height) return shape_error(87);
        // Composite onto transparent black, never the previous drag image.
        for (int row = 0; row < height; ++row) {
            auto from = in.at(sx, sy + row);
            auto to = target->pixels + row * width;
            for (int col = 0; col < width; ++col) {
                auto pixel = from[col];
                if (!(mode & 0x01000000)) pixel |= 0xff000000;
                to[col] = source_over(pixel, 0, mode);
            }
        }
    }
    finish_surface(*target, SurfaceUpdate::Layered);
    return 1;
}

}  // namespace gdi_detail

using namespace gdi_detail;

FrameClip frame_clip(u64 region, const WindowRect& window) {
    auto guard = lock_gdi();
    WindowReply storage;
    auto local = std::make_shared<Region>();
    // WM_NCPAINT carries a borrowed screen-space HRGN, not a client region.
    if (auto source = source_region(u32(region), storage)) {
        for (auto r : *source) {
            auto l = std::max(r.left, window.left), t = std::max(r.top, window.top);
            auto b = std::min(r.bottom, window.bottom), right = std::min(r.right, window.right);
            if (l < right && t < b)
                local->push_back({l - window.left, t - window.top, right - window.left, b - window.top});
        }
    }
    return local;
}

bool set_update_region(u64 handle, i32 left, i32 top, i32 right, i32 bottom) {
    auto guard = lock_gdi();
    auto o = lookup_region(handle);
    if (!o || !set_rect(o->rects, left, top, right, bottom)) return false;
    publish_region(*o);
    return true;
}
}  // namespace nt
