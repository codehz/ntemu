#include "gdi_internal.hpp"
#include <array>
#include "boot.hpp"
#include "csr.hpp"

namespace nt {
namespace gdi_detail {
u64 shape_error(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

u32 complexity(const Region& r) { return r.empty() ? 1 : r.size() == 1 ? 2 : 3; }

namespace {
bool valid_coord(i32 n) { return n >= -0x4000000 && n < 0x4000000; }
}  // namespace

// GDI32 creates a 1x1 handle, then assigns simple and empty rectangles
// directly in its decoded attribute slot. Complex regions live in win32k.
void publish_region(GdiObject& o) {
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
void sync_region(GdiObject& o) {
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
}  // namespace

// Shared WND shapes use the HWND (including generation) tagged with bit 31.
const Region* source_region(u32 h, WindowReply& storage) {
    if (auto o = find(h, region_type)) {
        sync_region(*o);
        return &o->rects;
    }
    if (!(h & 0x80000000)) return nullptr;
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = h & 0x7fffffff;
    storage = client().window(req);
    return !storage.error && storage.window.shaped ? &storage.window.region : nullptr;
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
    std::lock_guard guard(lock);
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

u64 create_region(GdiObject o) {
    std::lock_guard guard(lock);
    if (free_regions.empty()) {
        auto base = allocate(kPage);
        if (!base) return shape_error(8);
        for (u64 i = 0; i + sizeof(RegionAttr) <= kPage; i += sizeof(RegionAttr))
            free_regions.push_back(gp<RegionAttr>(base + i));
    }
    o.region = free_regions.back();
    publish_region(o);
    auto handle = create(region_type, std::move(o));
    if (handle) free_regions.pop_back();
    return handle;
}

NTSYS(NtGdiCreateRectRgn) {
    GdiObject o;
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
    GdiObject o;
    auto data = gp<WindowRect>(c.arg(2) + sizeof(header));
    o.rects.assign(data, data + header.count);
    for (auto r : o.rects) {
        if (!valid_coord(r.left) || !valid_coord(r.top) || !valid_coord(r.right) || !valid_coord(r.bottom) ||
            r.left >= r.right || r.top >= r.bottom) return shape_error(87);
    }
    return create_region(std::move(o));
}

NTSYS(NtGdiOffsetRgn) {
    std::lock_guard guard(lock);
    auto o = find(c.arg(0), region_type);
    if (!o) return shape_error(6);
    sync_region(*o);
    i32 dx = c.arg32(1), dy = c.arg32(2);
    for (auto r : o->rects) {
        if (i64(r.left) + dx < -0x4000000 || i64(r.top) + dy < -0x4000000 ||
            i64(r.right) + dx >= 0x4000000 || i64(r.bottom) + dy >= 0x4000000) return shape_error(87);
    }
    for (auto& r : o->rects) {
        r.left += dx;
        r.top += dy;
        r.right += dx;
        r.bottom += dy;
    }
    publish_region(*o);
    return complexity(o->rects);
}

NTSYS(NtGdiSetRectRgn) {
    std::lock_guard guard(lock);
    auto o = find(c.arg(0), region_type);
    if (!o || !set_rect(o->rects, c.arg32(1), c.arg32(2), c.arg32(3), c.arg32(4))) return 0;
    publish_region(*o);
    return 1;
}

NTSYS(NtGdiGetRgnBox) {
    if (!AddressSpace::get().writable(c.arg(1), sizeof(WindowRect))) return shape_error(998);
    std::lock_guard guard(lock);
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
    std::lock_guard guard(lock);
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
    std::lock_guard guard(lock);
    auto dest = find(c.arg(0), region_type);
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
        std::lock_guard guard(lock);
        auto o = find(h, region_type);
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
    std::lock_guard guard(lock);
    auto o = find(c.arg(1), region_type);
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

}  // namespace gdi_detail

using namespace gdi_detail;

bool set_update_region(u64 handle, i32 left, i32 top, i32 right, i32 bottom) {
    std::lock_guard guard(lock);
    auto o = find(handle, region_type);
    if (!o || !set_rect(o->rects, left, top, right, bottom)) return false;
    publish_region(*o);
    return true;
}
}  // namespace nt
