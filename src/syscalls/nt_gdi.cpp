#include "gdi.hpp"
#include "gdi_font.hpp"

#include <algorithm>
#include <array>
#include <cairo/cairo.h>
#include <cmath>
#include <optional>
#include <mutex>
#include <unordered_map>
#include <utility>
#include "boot.hpp"
#include "dib.hpp"
#include "frame_geometry.hpp"
#include "scroll.hpp"
#include "system_colors.hpp"
#include "csr.hpp"
#include "user_table.hpp"
#include "kernel_client.hpp"
#include "surface.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
// Win11 x64 GDI_HANDLE_ENTRY and the client-visible part of DC_ATTR. GDI32
// selects brushes and pens, moves the current point and sets colors without
// entering win32k. Read these fields directly rather than caching selections.
struct Entry {
    u64 object;
    u32 owner;
    u16 unique;
    u8 type, flags;
    u64 encoded;
};
struct Attr {
    u8 reserved[0x68];
    i32 mapping;
    u8 padding[0x34];
    u64 brush, pen;
    u32 background, raw_background, text, raw_text, fill, raw_fill, stroke, raw_stroke;
    i32 graphics;
    u8 modes[1], opaque, pad[2];
    i32 x, y;
    u32 bk_mode;
    u8 other[0x2c];
    u32 alignment, raw_alignment;
    u8 reserved118[0x10];
    u64 font;
    i32 raw_x, wx, wy, ww, wh, vx, vy, vw, vh;
    u32 transform_flags;
    u8 tail[1024-0x158];
};
static_assert(sizeof(Entry) == 24 && offsetof(Attr, font) == 0x128);
static_assert(sizeof(Attr) == 1024 && offsetof(Attr, transform_flags) == 0x154);
constexpr u32 dc_type = 1, bitmap = 5, font_type = 10, brush = 16, pen = 48;
constexpr u32 white = 0xffffff, invalid = 0xffffffff;
constexpr u32 slots = 65536;
constexpr u64 metadata = slots * sizeof(Entry);
std::mutex lock;
u64 table;
u32 stock[22];
u8 generations[slots];
u32 cursor = 32;
std::vector<Attr*> free_attrs;

struct Box {
    i64 l, t, r, b;
    bool empty() const { return r <= l || b <= t; }
    Box intersect(Box a) const {
        return {std::max(l,a.l), std::max(t,a.t), std::min(r,a.r), std::min(b,a.b)};
    }
    Box shift(i64 x, i64 y) const { return {l+x,t+y,r+x,b+y}; }
};
using Region = std::vector<WindowRect>;
struct Mapping {
    cairo_matrix_t world{1,0,0,1,0,0};
    std::optional<Region> clip;
};
struct SavedDC {
    Attr attr;
    u32 image, selected;
    Mapping mapping;
};
struct DC {
    Attr* attr;
    std::shared_ptr<Surface> target;
    u32 image;
    i64 x, y;
    Box clip;
    bool paint = false;
    bool screen = false;
    u32 selected = 0; // GDI32 writes DC_ATTR.font before NtGdiSelectFont.
    Mapping mapping{};
    std::vector<SavedDC> saved{};
    u64 hwnd = 0;
    i64 screen_x = 0, screen_y = 0;
};
struct RegionAttr {
    u32 flags, complexity;
    WindowRect bounds;
};
std::vector<RegionAttr*> free_regions;
struct GdiObject {
    u32 color = 0;
    int width = 1, height = 1;
    std::vector<u32> bits;
    bool monochrome = false;
    std::unique_ptr<DibStorage> dib;
    std::unique_ptr<DC> dc;
    std::vector<WindowRect> rects;
    RegionAttr* region = nullptr;
    std::unique_ptr<LogFont> font;
};
std::unordered_map<u32, GdiObject> objects;

u64 allocate(u64 bytes) {
    u64 p = 0;
    return ok(AddressSpace::get().allocate(p, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) ? p : 0;
}

GdiObject* find(u64 h, u32 type) {
    if ((h >> 16 & 127) != type) return nullptr;
    auto it = objects.find(u32(h));
    return it == objects.end() ? nullptr : &it->second;
}
DC* lookup_dc(u64 h) {
    auto o = find(h, dc_type);
    return o ? o->dc.get() : nullptr;
}

u32 publish(u32 index, u32 unique, GdiObject o) {
    u32 h = index | (unique << 16);
    // NtGdiInit2 returns the cookie. Page alignment makes its rotation zero.
    u64 encoded = o.dc ? reinterpret_cast<u64>(o.dc->attr) ^ table : 0;
    if (o.region) encoded = reinterpret_cast<u64>(o.region) ^ table;
    objects.emplace(h, std::move(o));
    gp<Entry>(table)[index] = {0, (unique & 128) ? 0u : u32(process().pid), u16(unique), u8(unique & 31), 0, encoded};
    return h;
}

constexpr u32 region_type = 4;

u32 create(u32 type, GdiObject o) {
    if (!table) return 0;
    for (unsigned n = 32; n < slots; ++n) {
        u32 index = cursor++;
        if (cursor == slots) cursor = 32;
        if (gp<Entry>(table)[index].type) continue;
        u32 generation = ++generations[index];
        if (type == region_type) generation &= 127; // Reserve bit 31 for WND shapes.
        return publish(index, type | (generation << 8), std::move(o));
    }
    return 0;
}

bool remove_object(u32 h) {
    auto it = objects.find(h);
    if (it == objects.end()) return false;
    if (h & 0x800000) return true;
    if (auto& d = it->second.dc) free_attrs.push_back(d->attr);
    else if (it->second.region) free_regions.push_back(it->second.region);
    else {
        for (auto& [id, o] : objects) {
            if (!o.dc) continue;
            auto a = o.dc->attr;
            if (a->brush == h || a->pen == h || a->font == h || o.dc->image == h) return false;
            for (const auto& s : o.dc->saved)
                if (s.attr.brush == h || s.attr.pen == h || s.attr.font == h || s.image == h || s.selected == h) return false;
        }
    }
    gp<Entry>(table)[u16(h)] = {};
    objects.erase(it);
    return true;
}

u32 new_dc(DC d) {
    if (free_attrs.empty()) {
        constexpr u64 stride = 1024;
        u64 base = allocate(16 * kPage);
        if (!base) return 0;
        for (u64 p = base; p < base + 16 * kPage; p += stride) free_attrs.push_back(gp<Attr>(p));
    }
    d.attr = free_attrs.back();
    std::memset(d.attr, 0, 1024);
    auto& a = *d.attr;
    a.brush = stock[0];
    a.pen = stock[7];
    a.font = d.selected = stock[13];
    a.background = a.raw_background = a.fill = a.raw_fill = white;
    a.bk_mode = a.opaque = 2;
    a.graphics = a.mapping = a.ww = a.wh = a.vw = a.vh = 1;
    // Force GDI32 to request TransformPoints rather than use stale cached matrices.
    a.transform_flags = 0xe010;
    GdiObject obj;
    obj.dc = std::make_unique<DC>(std::move(d));
    auto h = create(dc_type, std::move(obj));
    if (h) free_attrs.pop_back();
    return h;
}
}  // namespace

u64 control_font() {
    std::lock_guard guard(lock);
    return stock[17]; // DEFAULT_GUI_FONT
}

u64 init_gdi() {
    std::lock_guard guard(lock);
    if (table) return table;
    table = allocate(metadata + kPage);
    if (!table) return 0;
    *gp<u64>(process().peb + 0xf8) = table;
    // GdiProcessSetup checks this DEVCAPS flag before initializing the
    // language pack and its script properties used by COMCTL32 v6 Edit.
    *gp<u32>(table + metadata + 0x94) = 1;
    constexpr u32 colors[] = {white,0xc0c0c0,0x808080,0x404040,0,invalid,white,0,invalid};
    for (unsigned id = 0; id <= 21; ++id) {
        if (id == 9 || id == 20) continue;
        u32 type = id <= 5 || id == 18 ? brush : id <= 8 || id == 19 ? pen :
                   id == 21 ? bitmap : id == 15 ? 8 : font_type;
        GdiObject o;
        if (id <= 8) o.color = colors[id];
        if (type == bitmap) o.bits.resize(1);
        if (type == font_type) o.font = std::make_unique<LogFont>(stock_font(id));
        stock[id] = publish(id + 1, type | 128, std::move(o));
        gp<u64>(table + metadata + 0xb0)[id] = stock[id];
    }
    // GetSysColorBrush reads these handles directly from session SERVERINFO.
    for (u32 i = 0; i < std::size(system_colors); ++i) {
        GdiObject o;
        o.color = system_colors[i];
        publish(32 + i, brush | 128, std::move(o));
    }
    return table;
}

u64 acquire_dc(u64 hwnd, bool window) {
    DC d{};
    if (!hwnd) {
        // A screen DC provides display font metrics and compatible objects.
        // Seamless mode has no writable desktop surface, so its clip is empty.
        d.screen = true;
        d.image = stock[21];
        std::lock_guard guard(lock);
        return new_dc(std::move(d));
    }
    d.hwnd = hwnd;
    // Window coordinates are relative to the parent's client origin. Intersect
    // each ancestor's client area before advancing into the next coordinate space.
    for (unsigned depth = 0; depth < 256; ++depth) {
        WindowRequest req{WindowOp::Lookup};
        req.window.hwnd = hwnd;
        auto reply = client().window(req);
        if (reply.error) return 0;
        auto& w = reply.window;
        auto f = !depth && window ? FrameInsets{} : frame_insets(w);
        Box bounds{0,0,i64(w.width)-f.left-f.right,i64(w.height)-f.top-f.bottom};
        d.clip = depth ? d.clip.intersect(bounds.shift(-d.x,-d.y)) : bounds;
        d.x += f.left;
        d.y += f.top;
        if (!w.parent) {
            // Hidden, zero-sized popup ancestors have no backing surface.
            // Their children still need a DC to consume WM_PAINT and query metrics.
            if (w.width <= 0 || w.height <= 0) {
                d.clip = {};
                d.screen = true;
                d.image = stock[21];
                std::lock_guard guard(lock);
                return new_dc(std::move(d));
            }
            d.target = surface(w.hwnd);
            if (!d.target) return 0;
            Box extent{0,0,d.target->width,d.target->height};
            d.clip = d.clip.intersect(extent.shift(-d.x,-d.y));
            d.screen_x = d.x + w.x;
            d.screen_y = d.y + w.y;
            std::lock_guard guard(lock);
            return new_dc(std::move(d));
        }
        d.x += w.x;
        d.y += w.y;
        hwnd = w.parent;
    }
    return 0;
}

void clip_dc(u64 h, int l, int t, int r, int b) {
    std::lock_guard guard(lock);
    if (auto d = lookup_dc(h)) {
        d->clip = d->clip.intersect({l,t,r,b});
        d->paint = true;
    }
}

bool release_dc(u64 h) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(h);
    if (!d || (!d->target && !d->screen)) return false;
    // Publish the paint transaction once, after erase and all GDI operations.
    auto b = d->clip;
    if (d->paint && !b.empty()) present(*d->target, b.l+d->x, b.t+d->y, b.r-b.l, b.b-b.t);
    return remove_object(u32(h));
}

namespace {

u64 shape_error(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

u32 complexity(const Region& r) { return r.empty() ? 1 : r.size() == 1 ? 2 : 3; }

bool valid_coord(i32 n) { return n >= -0x4000000 && n < 0x4000000; }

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

#include "gdi_dc.hpp"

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

NTSYS(NtGdiCreateCompatibleDC) {
    std::lock_guard guard(lock);
    if (c.arg(0) && !lookup_dc(c.arg(0))) return 0;
    return new_dc({nullptr, {}, stock[21], 0, 0, {0,0,1,1}});
}

NTSYS(NtGdiGetDCforBitmap) {
    std::lock_guard guard(lock);
    if (!find(c.arg(0), bitmap) || c.arg32(0) == stock[21]) return 0;
    for (const auto& [id, o] : objects)
        if (o.dc && o.dc->image == c.arg32(0)) return id;
    return 0;
}

NTSYS(NtGdiOpenDCW) {
    return c.arg(0) || c.arg(1) || c.arg(2) ? 0 : acquire_dc(0, false);
}

u32 make_bitmap(i32 width, i32 height, u64 data) {
    if (width < 1 || height < 1 || width > 32767 || height > 32767 || i64(width)*height > 67108864) return 0;
    size_t count = size_t(width) * height;
    if (data && !AddressSpace::get().readable(data, count * 4)) return 0;
    GdiObject o;
    o.width = width;
    o.height = height;
    if (data) o.bits.assign(gp<u32>(data), gp<u32>(data) + count);
    else o.bits.resize(count);
    return create(bitmap, std::move(o));
}
NTSYS(NtGdiCreateDIBSection) {
    auto& vm = AddressSpace::get();
    u64 out = c.arg(8), ptr = c.arg(3);
    if (!vm.writable(out, sizeof(u64))) return 0;
    *gp<u64>(out) = 0;
    if (c.arg32(4) > 1 || c.arg32(5) < sizeof(BitmapInfoHeader) || !vm.readable(ptr, sizeof(BitmapInfoHeader))) return 0;
    BitmapInfoHeader header;
    std::memcpy(&header, gp<void>(ptr), sizeof(header));
    GdiObject o;
    o.dib = std::make_unique<DibStorage>();
    if (header.compression == 3) { // BI_BITFIELDS in native XRGB order
        if (c.arg32(5) < 52 || !vm.readable(ptr, 52)) return 0;
        constexpr u32 rgb[] = {0xff0000, 0xff00, 0xff};
        if (std::memcmp(gp<void>(ptr + 40), rgb, sizeof(rgb))) return 0;
        std::memcpy(o.dib->desc.masks, rgb, sizeof(rgb));
    } else if (header.compression) return 0;
    std::lock_guard guard(lock);
    if (c.arg(0) && !lookup_dc(c.arg(0))) return 0;
    if (!o.dib->init(header, c.arg(1), c.arg32(2))) return 0;
    auto& bm = o.dib->desc.bitmap;
    o.width = bm.width;
    o.height = bm.height;
    auto bits = bm.bits;
    auto handle = create(bitmap, std::move(o));
    if (handle) *gp<u64>(out) = bits;
    return handle;
}

NTSYS(NtGdiCreateCompatibleBitmap) {
    std::lock_guard guard(lock);
    if (!lookup_dc(c.arg(0))) return 0;
    if (!c.arg32(1) || !c.arg32(2)) return stock[21];
    return make_bitmap(c.arg32(1), c.arg32(2), 0);
}
NTSYS(NtGdiCreateBitmap) {
    std::lock_guard guard(lock);
    if (c.arg32(2) == 1 && c.arg32(3) == 1) {
        // USER32 creates monochrome pattern masks for DrawState. DDB rows
        // are WORD aligned, with the leftmost pixel in the high bit.
        u32 width = c.arg32(0), height = c.arg32(1);
        u64 data = c.arg(4), stride = ((u64(width) + 15) / 16) * 2;
        if (data && !AddressSpace::get().readable(data, stride * height)) return 0;
        u32 handle = make_bitmap(width, height, 0);
        if (!handle) return 0;
        auto mask = find(handle, bitmap);
        mask->monochrome = true;
        if (!data) return handle;
        auto& pixels = mask->bits;
        for (u32 y = 0; y < height; ++y) {
            auto row = gp<u8>(data + stride * y);
            for (u32 x = 0; x < width; ++x)
                pixels[y * width + x] = row[x / 8] & (0x80 >> (x % 8)) ? white : 0;
        }
        return handle;
    }
    if (c.arg32(2) != 1 || c.arg32(3) != 32) return 0;
    return make_bitmap(c.arg32(0), c.arg32(1), c.arg(4));
}
NTSYS(NtGdiSelectBitmap) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    u32 h = c.arg32(1);
    auto o = find(h, bitmap);
    if (!d || d->target || d->screen || !o) return 0;
    if (h != stock[21]) {
        for (auto& [id, obj] : objects) {
            if (!obj.dc || obj.dc.get() == d) continue;
            if (obj.dc->image == h) return 0;
            for (const auto& s : obj.dc->saved) if (s.image == h) return 0;
        }
    }
    d->clip = {0,0,o->width,o->height};
    return std::exchange(d->image, h);
}
NTSYS(NtGdiGetDCObject) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    switch (c.arg32(1) >> 16) {
        case bitmap: return d->image;
        case brush: return d->attr->brush;
        case pen: return d->attr->pen;
        case font_type: return d->attr->font;
        case 8: return stock[15];
        default: return 0;
    }
}
NTSYS(NtGdiCreateSolidBrush) {
    std::lock_guard guard(lock);
    GdiObject o;
    o.color = c.arg32(0) & white;
    return create(brush, std::move(o));
}
NTSYS(NtGdiCreatePatternBrushInternal) {
    std::lock_guard guard(lock);
    auto source = find(c.arg(0), bitmap);
    if (!source || source->bits.empty()) return 0;
    // A pattern brush outlives the source DDB.
    GdiObject o;
    o.width = source->width;
    o.height = source->height;
    o.monochrome = source->monochrome;
    o.bits = source->bits;
    return create(brush, std::move(o));
}
NTSYS(NtGdiCreatePen) {
    std::lock_guard guard(lock);
    if (c.arg32(0) == 5) return stock[8];
    if (c.arg32(0) != 0) return 0;
    GdiObject o;
    o.width = std::clamp<i64>(std::abs(i64(i32(c.arg32(1)))), 1, 32767);
    o.color = c.arg32(2) & white;
    return create(pen, std::move(o));
}
u64 select(Call& c, u32 type) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d || !find(c.arg(1), type)) return 0;
    return std::exchange(type == brush ? d->attr->brush : d->attr->pen, c.arg(1));
}
NTSYS(NtGdiSelectBrush) { return select(c, brush); }
NTSYS(NtGdiSelectPen) { return select(c, pen); }

NTSYS(NtGdiHfontCreate) {
    if (c.arg32(1) < sizeof(LogFont) || !AddressSpace::get().readable(c.arg(0), sizeof(LogFont))) return 0;
    GdiObject o;
    o.font = std::make_unique<LogFont>(*gp<LogFont>(c.arg(0)));
    o.font->face[31] = 0;
    std::lock_guard guard(lock);
    auto h = create(font_type, std::move(o));
    // GDI32 owns the LOCALFONT passed after the four public creation arguments.
    if (h && c.arg(4)) gp<Entry>(table)[u16(h)].encoded = c.arg(4) ^ table;
    return h;
}

NTSYS(NtGdiSelectFont) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d || !find(c.arg(1), font_type)) return 0;
    d->attr->font = c.arg32(1);
    return std::exchange(d->selected, c.arg32(1));
}

NTSYS(NtGdiExtGetObjectW) {
    std::lock_guard guard(lock);
    auto h = c.arg32(0), size = c.arg32(1);
    auto dest = c.arg(2);
    if (auto image = find(h, bitmap)) {
        if (!dest) return sizeof(BitmapDescription);
        if (i32(size) < i32(sizeof(BitmapDescription))) return 0;
        BitmapDescription bm{0, image->width, image->height, image->width * 4, 1, 32, 0, 0};
        if (image->monochrome) {
            bm.depth = 1;
            bm.stride = ((image->width + 15) / 16) * 2;
        }
        const void* data = &bm;
        if (image->dib) data = &image->dib->desc;
        size = image->dib && size >= sizeof(DibDescription) ? sizeof(DibDescription) : sizeof(bm);
        if (!AddressSpace::get().writable(dest, size)) return 0;
        std::memcpy(gp<void>(dest), data, size);
        return size;
    }
    auto o = find(h, font_type);
    if (!o || i32(size) < 0) return 0;
    if (!dest) return sizeof(LogFont);
    size = std::min<u32>(size, sizeof(LogFont));
    if (!size || !AddressSpace::get().writable(dest, size)) return 0;
    memcpy(gp<u8>(dest), o->font.get(), size);
    return size;
}

const LogFont* selected_font(DC* d) {
    auto o = d ? find(d->attr->font, font_type) : nullptr;
    return o ? o->font.get() : nullptr;
}

NTSYS(NtGdiGetDeviceCaps) {
    {
        std::lock_guard guard(lock);
        if (!lookup_dc(c.arg(0))) return 0;
    }
    switch (c.arg32(1)) {
    case 2: return 1; // DT_RASDISPLAY
    case 12: return 32;
    case 14: return 1;
    case 24: return invalid; // NUMCOLORS for true color
    case 8: case 10: case 88: case 90: case 117: case 118: {
        auto display = client().window(WindowRequest{WindowOp::Monitor});
        if (display.error) return 0;
        if (c.arg32(1) == 88 || c.arg32(1) == 90) return display.value;
        return c.arg32(1) == 8 || c.arg32(1) == 118 ? display.window.width : display.window.height;
    }
    default: return 0;
    }
}

#include "gdi_glyph.hpp"

NTSYS(NtGdiGetRealizationInfo) {
    struct Realization {
        u32 size, flags, cache, instance, files;
        u16 face, simulations;
    };
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(1), 4)) return 0;
    auto size = *gp<u32>(c.arg(1));
    // Win11 Uniscribe requests the extended record before reading the cmap.
    if (size != 16 && size != sizeof(Realization) && size != 0x32c) return 0;
    if (!vm.writable(c.arg(1), size)) return 0;
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    auto ft = glyph_face(c);
    if (!d || !ft) return 0;
    // Uniscribe caches glyph indices per realization, not per DC.
    auto id = u32(d->attr->font);
    Realization info{size, FT_IS_SCALABLE(ft) ? 3u : 1u, id, id, 1, u16(ft->face_index), 0};
    memcpy(gp<void>(c.arg(1)), &info, std::min<size_t>(size, sizeof(info)));
    if (size > sizeof(info)) memset(gp<u8>(c.arg(1)) + sizeof(info), 0, size - sizeof(info));
    return 1;
}

NTSYS(NtGdiFontIsLinked) {
    std::lock_guard guard(lock);
    auto f = selected_font(lookup_dc(c.arg(0)));
    if (!f) return 0;
    auto primary = font_face(f->face, f->weight, f->italic);
    auto fallback = font_face(f->face, f->weight, f->italic, 0x4e00);
    return primary && fallback && primary != fallback;
}

// x64 OUTLINETEXTMETRICW. GDI32full's script cache reads the trailing
// names by byte offset, not by pointer, even for a Unicode Edit control.
struct OutlineMetric {
    u32 size;
    TextMetric text;
    u8 filler, panose[10], pad;
    u32 selection, type;
    i32 rise, run, angle;
    u32 em;
    i32 ascent, descent;
    u32 gap, cap, xheight;
    i32 left, top, right, bottom, mac_ascent, mac_descent;
    u32 mac_gap, min_ppem;
    i32 sub_x, sub_y, sub_dx, sub_dy, super_x, super_y, super_dx, super_dy;
    u32 strike_size;
    i32 strike_pos, underline_size, underline_pos;
    u64 family, face, style, full;
};
static_assert(sizeof(OutlineMetric) == 232);

NTSYS(NtGdiGetOutlineTextMetricsInternalW) {
    std::lock_guard guard(lock);
    auto f = selected_font(lookup_dc(c.arg(0)));
    if (!f) return 0;
    std::u16string_view name = f->face[0] ? f->face : u"Segoe UI";
    std::u16string_view style = f->weight >= 700 ? (f->italic ? u"Bold Italic" : u"Bold") :
                                                (f->italic ? u"Italic" : u"Regular");
    OutlineMetric m{};
    m.family = m.face = m.full = sizeof(m);
    m.style = m.family + (name.size() + 1) * 2;
    m.size = m.style + (style.size() + 1) * 2;
    if (!c.arg(2)) return m.size;
    u32 size = std::min(c.arg32(1), m.size);
    if (!size || !AddressSpace::get().writable(c.arg(2), size)) return 0;
    FontMeasure measure(*f);
    auto ft = glyph_face(c);
    if (!ft || !FT_IS_SCALABLE(ft) || cairo_status(measure.cr) != CAIRO_STATUS_SUCCESS) return 0;
    m.text = measure.metric;
    auto px = [ft](FT_Pos v) -> i32 { return std::lround(FT_MulFix(v, ft->size->metrics.y_scale) / 64.); };
    m.em = ft->units_per_EM;
    m.rise = 1;
    m.ascent = m.mac_ascent = px(ft->ascender);
    m.descent = m.mac_descent = px(ft->descender);
    m.gap = m.mac_gap = std::max(0, px(ft->height - ft->ascender + ft->descender));
    m.left = px(ft->bbox.xMin);
    m.right = px(ft->bbox.xMax);
    m.top = px(ft->bbox.yMax);
    m.bottom = px(ft->bbox.yMin);
    m.underline_size = std::max(1, px(ft->underline_thickness));
    m.underline_pos = px(ft->underline_position);
    if (auto os = static_cast<TT_OS2*>(FT_Get_Sfnt_Table(ft, ft_sfnt_os2))) {
        memcpy(m.panose, os->panose, sizeof(m.panose));
        m.selection = os->fsSelection;
        m.type = os->fsType;
        m.sub_x = px(os->ySubscriptXSize);
        m.sub_y = px(os->ySubscriptYSize);
        m.sub_dx = px(os->ySubscriptXOffset);
        m.sub_dy = px(os->ySubscriptYOffset);
        m.super_x = px(os->ySuperscriptXSize);
        m.super_y = px(os->ySuperscriptYSize);
        m.super_dx = px(os->ySuperscriptXOffset);
        m.super_dy = px(os->ySuperscriptYOffset);
        m.strike_size = std::max(1, px(os->yStrikeoutSize));
        m.strike_pos = px(os->yStrikeoutPosition);
        m.cap = std::max(0, px(os->sCapHeight));
        m.xheight = std::max(0, px(os->sxHeight));
    }
    auto out = gp<u8>(c.arg(2));
    memcpy(out, &m, std::min<size_t>(size, sizeof(m)));
    if (size > m.family) memcpy(out + m.family, name.data(), std::min<u64>(size, m.style) - m.family);
    if (size > m.style) memcpy(out + m.style, style.data(), size - m.style);
    return size;
}

NTSYS(NtGdiGetTextMetricsW) {
    // Win11 GDI32 requests TEXTMETRICW followed by an eight-byte extension.
    auto size = std::min<u32>(c.arg32(2), sizeof(TextMetric) + 8);
    if (size < sizeof(TextMetric) || !AddressSpace::get().writable(c.arg(1), size)) return 0;
    std::lock_guard guard(lock);
    auto f = selected_font(lookup_dc(c.arg(0)));
    if (!f) return 0;
    FontMeasure measure(*f);
    if (cairo_status(measure.cr) != CAIRO_STATUS_SUCCESS) return 0;
    auto out = gp<u8>(c.arg(1));
    memcpy(out, &measure.metric, sizeof(TextMetric));
    memset(out + sizeof(TextMetric), 0, size - sizeof(TextMetric));
    return 1;
}

NTSYS(NtGdiGetTextFaceW) {
    std::lock_guard guard(lock);
    auto f = selected_font(lookup_dc(c.arg(0)));
    if (!f) return 0;
    auto face = f->face[0] ? f->face : u"Segoe UI";
    u32 len = std::char_traits<char16_t>::length(face) + 1;
    if (!c.arg(2)) return len;
    len = std::min(len, c.arg32(1));
    if (!len || !AddressSpace::get().writable(c.arg(2), len * 2)) return 0;
    auto out = gp<char16_t>(c.arg(2));
    std::copy_n(face, len - 1, out);
    out[len - 1] = 0;
    return len;
}

bool text_extent(Call& c, bool extended) {
    u32 count = c.arg32(2);
    auto dest = c.arg(extended ? 6 : 3);
    u64 fit = extended ? c.arg(4) : 0, dx = extended ? c.arg(5) : 0;
    auto& vm = AddressSpace::get();
    if (count > 65535 || (count && !vm.readable(c.arg(1), count * 2)) || !vm.writable(dest, 8) ||
        (fit && !vm.writable(fit, 4)) || (dx && count && !vm.writable(dx, count * 4))) return false;
    std::lock_guard guard(lock);
    auto f = selected_font(lookup_dc(c.arg(0)));
    if (!f) return false;
    FontMeasure measure(*f);
    int width = text_run(measure.cr, *f, gp<char16_t>(c.arg(1)), count, gp<i32>(dx), gp<i32>(fit),
                         c.arg32(3), false, 0, 0, c.arg32(extended ? 7 : 4) & 2);
    if (cairo_status(measure.cr) != CAIRO_STATUS_SUCCESS) return false;
    gp<i32>(dest)[0] = width;
    gp<i32>(dest)[1] = count ? measure.metric.height : 0;
    return true;
}
NTSYS(NtGdiGetTextExtent) { return text_extent(c, false); }
NTSYS(NtGdiGetTextExtentExW) { return text_extent(c, true); }

NTSYS(NtGdiDeleteObjectApp) {
    std::lock_guard guard(lock);
    return remove_object(c.arg32(0));
}

// COLORREF and XRGB8888 have opposite red/blue channel order.
u32 swap_rb(u32 rgb) { return __builtin_bswap32(rgb) >> 8; }
struct Raster {
    DC& d;
    cairo_matrix_t transform = device_matrix(d);
    std::pair<i64,i64> map(i64 x, i64 y) const { return mapped(transform,x,y); }
    bool visible(i64 x, i64 y) const { return dc_visible(d,x,y); }
    u32* bits;
    int width, height, stride;
    explicit Raster(DC& dc) : d(dc) {
        if (d.target) {
            bits = d.target->pixels;
            stride = width = d.target->width;
            height = d.target->height;
        } else {
            auto o = find(d.image, bitmap);
            bits = o->dib ? o->dib->pixels : o->bits.data();
            stride = o->dib ? o->dib->stride : o->width;
            width = o->width;
            height = o->height;
        }
    }
    u32* at(i64 x, i64 y) const { return bits + (y+d.y)*stride + x+d.x; }
    void damage(Box b) const {
        b = b.intersect(d.clip);
        if (d.target && !d.paint && !b.empty()) present(*d.target, b.l+d.x, b.t+d.y, b.r-b.l, b.b-b.t);
    }
};

NTSYS(NtGdiGetPixel) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d) return invalid;
    Raster in(*d);
    auto [x,y] = in.map(i32(c.arg32(1)), i32(c.arg32(2)));
    return in.visible(x,y) ? swap_rb(*in.at(x,y)) : invalid;
}
NTSYS(NtGdiSetPixel) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d) return invalid;
    Raster out(*d);
    auto [x,y] = out.map(i32(c.arg32(1)), i32(c.arg32(2)));
    if (!out.visible(x,y)) return invalid;
    Box b{x,y,x+1,y+1};
    *out.at(x,y) = swap_rb(c.arg32(3));
    out.damage(b);
    return c.arg32(3) & white;
}

u32 color(DC& d, u64 h, u32 type) {
    if (h == stock[18]) return d.attr->fill;
    if (h == stock[19]) return d.attr->stroke;
    auto o = find(h,type);
    return o ? o->color : invalid;
}

bool pattern(DC& d, Box b, u32 rop, u64 h) {
    Raster out(d);
    b = mapped_box(out.transform,b).intersect(d.clip);
    if (b.empty()) return true;
    u32 value;
    auto tile = find(h, brush);
    switch (rop) {
        case 0x005a0049: // PATINVERT
        case 0x00f00021: // PATCOPY
            value = color(d,h,brush);
            if (value == invalid) return h == stock[5];
            break;
        case 0x00000042: value = 0; tile = nullptr; break;
        case 0x00ff0062: value = white; tile = nullptr; break;
        default: return false;
    }
    auto fill = [&](Box v) {
        if (v.empty()) return;
        bool invert = rop == 0x005a0049;
        for (i64 y = v.t; y < v.b; ++y) {
            auto pixel = out.at(v.l, y);
            if (!tile || tile->bits.empty()) {
                if (!invert) std::fill_n(pixel, v.r - v.l, swap_rb(value));
                else for (i64 x = v.l; x < v.r; ++x) *pixel++ ^= swap_rb(value);
                continue;
            }
            auto row = tile->bits.data() + (y % tile->height) * tile->width;
            for (i64 x = v.l; x < v.r; ++x, ++pixel) {
                auto p = row[x % tile->width];
                if (tile->monochrome) p = swap_rb(p ? d.attr->background : d.attr->text);
                if (invert) *pixel ^= p & white;
                else *pixel = p;
            }
        }
    };
    if (d.mapping.clip) {
        for (auto r : *d.mapping.clip) fill(b.intersect({r.left,r.top,r.right,r.bottom}));
    } else fill(b);
    out.damage(b);
    return true;
}
Box blit_box(Call& c) {
    i64 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    return {x,y,x+i32(c.arg32(3)),y+i32(c.arg32(4))};
}
u32 control_brush(DC& d, u32 message) {
    // WM_CTLCOLOREDIT and WM_CTLCOLORLISTBOX use COLOR_WINDOW;
    // the other classic controls share COLOR_BTNFACE with the dialog.
    u32 index = message == 0x133 || message == 0x134 ? 5 : 15;
    auto& a = *d.attr;
    a.background = a.raw_background = system_colors[index];
    a.text = a.raw_text = system_colors[8]; // COLOR_WINDOWTEXT
    return ((brush | 128) << 16) | (32 + index);
}
NTSYS(NtUserFillWindow) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(2));
    if (!d) return 0;
    auto b = c.arg(3);
    if (b < 7) b = control_brush(*d, 0x132 + b);
    return pattern(*d, d->clip, 0x00f00021, b);
}

NTSYS(NtGdiPatBlt) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    return d && pattern(*d, blit_box(c), c.arg32(5), d->attr->brush);
}
NTSYS(NtGdiPolyPatBlt) {
    struct Pat { i32 x, y, w, h; u64 brush; };
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    u32 count = c.arg32(3);
    if (!d || !AddressSpace::get().readable(c.arg(2), count * sizeof(Pat))) return 0;
    auto p = gp<Pat>(c.arg(2));
    for (u32 i = 0; i < count; ++i, ++p) {
        Box b{p->x,p->y,i64(p->x)+p->w,i64(p->y)+p->h};
        if (!pattern(*d,b,c.arg32(1),p->brush)) return 0;
    }
    return 1;
}
#include "gdi_blit.hpp"
#include "gdi_icons.hpp"

struct Canvas : Raster {
    cairo_t* cr;
    explicit Canvas(DC& dc) : Raster(dc) {
        auto image = cairo_image_surface_create_for_data(reinterpret_cast<u8*>(bits), CAIRO_FORMAT_RGB24,
                                                         width,height,stride*4);
        cr = cairo_create(image);
        cairo_surface_destroy(image);
        cairo_translate(cr,d.x,d.y);
        auto b = d.clip;
        cairo_rectangle(cr,b.l,b.t,b.r-b.l,b.b-b.t);
        cairo_clip(cr);
        if (d.mapping.clip) {
            for (auto r : *d.mapping.clip) cairo_rectangle(cr,r.left,r.top,r.right-r.left,r.bottom-r.top);
            cairo_clip(cr);
        }
        cairo_set_antialias(cr,CAIRO_ANTIALIAS_NONE);
    }
    ~Canvas() { cairo_destroy(cr); }
    void source(u32 rgb) {
        cairo_set_source_rgb(cr,(rgb & 255)/255.,(rgb >> 8 & 255)/255.,(rgb >> 16 & 255)/255.);
    }
    bool finish(Box b) {
        cairo_surface_flush(cairo_get_target(cr));
        if (cairo_status(cr) != CAIRO_STATUS_SUCCESS) return false;
        damage(b);
        return true;
    }
};

// USER32 selects a five-image strip per control (normal, checked,
// pushed/inactive, pushed checked, inactive checked). The radio mask
// precedes the strips; composite the circle directly over its background.
constexpr u32 radio_mask = 0x47, check_base = 0x48, radio_base = 0x4d, mixed_base = 0x52;

int indicator_size(u32 image) {
    if (image < radio_mask || image >= mixed_base + 5) return 0;
    auto view = user_view();
    return view ? view->metrics[71] : 0; // SM_CXMENUCHECK
}

NTSYS(NtUserGetOemBitmapSize) {
    int side = indicator_size(c.arg32(0));
    if (!side || !AddressSpace::get().writable(c.arg(1), 8)) return 0;
    auto size = gp<i32>(c.arg(1));
    size[0] = size[1] = side;
    return 1;
}

NTSYS(NtUserBitBltSysBmp) {
    u32 image = c.arg32(3);
    int side = indicator_size(image);
    if (!side) return 0;
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    if (d->clip.empty()) return 1;
    Canvas out(*d);
    auto [x, y] = out.map(i32(c.arg32(1)), i32(c.arg32(2)));
    auto cr = out.cr;
    cairo_translate(cr, x, y);
    cairo_scale(cr, side / 15., side / 15.);
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_DEFAULT);
    bool radio = image == radio_mask || (image >= radio_base && image < mixed_base);
    u32 state = image == radio_mask ? 0 : (image - check_base) % 5;
    if (radio) cairo_arc(cr, 7.5, 7.5, 6, 0, 2 * M_PI);
    else cairo_rectangle(cr, 1.5, 1.5, 12, 12);
    out.source(system_colors[state >= 2 ? 15 : 5]);
    cairo_fill_preserve(cr);
    cairo_set_line_width(cr, 1);
    out.source(system_colors[state == 2 || state == 4 ? 16 : 21]);
    cairo_stroke(cr);
    out.source(system_colors[state == 4 ? 17 : 18]);
    if (image >= mixed_base) {
        cairo_rectangle(cr, 4, 6, 7, 3);
        cairo_fill(cr);
    } else if (state == 1 || state >= 3) {
        if (radio) {
            cairo_arc(cr, 7.5, 7.5, 3, 0, 2 * M_PI);
            cairo_fill(cr);
        } else {
            cairo_set_line_width(cr, 2);
            cairo_move_to(cr, 3.5, 7.5);
            cairo_line_to(cr, 6.5, 10.5);
            cairo_line_to(cr, 11.5, 4.5);
            cairo_stroke(cr);
        }
    }
    return out.finish({x, y, x + side, y + side});
}

enum class Primitive { Rectangle, Ellipse, Line };
bool primitive(Call& c, Primitive kind) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    if (!d) return false;
    auto& a = *d->attr;
    i64 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    bool line = kind == Primitive::Line;
    i64 r = line ? std::exchange(a.x,x) : i32(c.arg32(3));
    i64 b = line ? std::exchange(a.y,y) : i32(c.arg32(4));
    if (d->clip.empty()) return true;
    Canvas out(*d);
    bool rotated = out.transform.xy || out.transform.yx;
    if (rotated) cairo_transform(out.cr,&out.transform);
    else {
        std::tie(x,y) = out.map(x,y);
        std::tie(r,b) = out.map(r,b);
    }
    auto cr = out.cr;
    auto p = find(a.pen,pen);
    auto edge = color(*d,a.pen,pen);
    int w = p && edge != invalid ? p->width : 0;
    if (line) {
        // A cosmetic LineTo includes the starting pixel but not the endpoint.
        if (!w) return true;
        double length = std::hypot(double(x-r),double(y-b));
        if (!length) return true;
        double ox = .5 - (x-r)*.5/length, oy = .5 - (y-b)*.5/length;
        cairo_move_to(cr,r+ox,b+oy);
        cairo_line_to(cr,x+ox,y+oy);
    } else {
        if (x > r) std::swap(x,r);
        if (y > b) std::swap(y,b);
        if (x == r || y == b) return true;
        double inset = w ? .5 : 0;
        if (kind == Primitive::Ellipse && r-x > 1 && b-y > 1) {
            cairo_save(cr);
            cairo_translate(cr,(r+x)*.5,(b+y)*.5);
            cairo_scale(cr,(r-x)*.5-inset,(b-y)*.5-inset);
            cairo_arc(cr,0,0,1,0,2*M_PI);
            cairo_restore(cr);
        } else cairo_rectangle(cr,x+inset,y+inset,r-x-2*inset,b-y-2*inset);
        auto fill = color(*d,a.brush,brush);
        if (fill != invalid) {
            out.source(fill);
            cairo_fill_preserve(cr);
        }
    }
    if (w) {
        out.source(edge);
        cairo_set_line_width(cr,w);
        cairo_stroke(cr);
    }
    if (rotated) return out.finish(d->clip);
    return out.finish({std::min(x,r)-w,std::min(y,b)-w,std::max(x,r)+w+1,std::max(y,b)+w+1});
}
NTSYS(NtGdiRectangle) { return primitive(c,Primitive::Rectangle); }
NTSYS(NtGdiEllipse) { return primitive(c,Primitive::Ellipse); }
NTSYS(NtGdiLineTo) { return primitive(c,Primitive::Line); }
NTSYS(NtGdiExtTextOutW) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    u32 flags = c.arg32(3), count = c.arg32(6);
    bool paired = flags & 0x2000, indexed = flags & 0x10;
    auto spacing = gp<i32>(c.arg(7));
    if (!d || count > 8192 || (count && spacing && !AddressSpace::get().readable(c.arg(7), count * (paired ? 8 : 4)))) return 0;
    if (count && !AddressSpace::get().readable(c.arg(5),count*2)) return 0;
    if (d->clip.empty()) return 1;
    Canvas out(*d);
    cairo_transform(out.cr,&out.transform);
    auto cr = out.cr;
    auto& a = *d->attr;
    if ((flags & 6) && c.arg(4)) {
        if (!AddressSpace::get().readable(c.arg(4),16)) return 0;
        auto r = gp<i32>(c.arg(4));
        cairo_rectangle(cr,r[0],r[1],double(r[2])-r[0],double(r[3])-r[1]);
        if (flags & 2) {
            out.source(a.background);
            cairo_fill_preserve(cr);
        }
        if (flags & 4) cairo_clip(cr);
        else cairo_new_path(cr);
    }
    if (count) {
        auto f = selected_font(d);
        if (!f) return 0;
        auto text = gp<char16_t>(c.arg(5));
        double x = i32(c.arg32(1)), y = i32(c.arg32(2));
        auto font = realize_font(cr, *f);
        int width = 0;
        // Qt rasterizes individual glyphs into tight DIBs with TA_BASELINE.
        if ((a.alignment & 24) == 24) y -= font.ascent;
        else if (a.alignment & 8) y -= font.height;
        if (a.bk_mode == 2 || (a.alignment & 6)) {
            width = text_run(cr, *f, text, count, nullptr, nullptr, 0, false, 0, 0, indexed, spacing, paired);
            if ((a.alignment & 6) == 6) x -= width / 2;
            else if (a.alignment & 2) x -= width;
        }
        if (a.bk_mode == 2) {
            out.source(a.background);
            cairo_rectangle(cr,x,y,width,font.height);
            cairo_fill(cr);
        }
        out.source(a.text);
        width = text_run(cr, *f, text, count, nullptr, nullptr, 0, true, x, y + font.ascent, indexed, spacing, paired);
        if (font.underline) cairo_rectangle(cr, x, y + font.ascent + 1, width, 1);
        if (font.strike) cairo_rectangle(cr, x, y + font.ascent * 2 / 3, width, 1);
        if (font.underline || font.strike) cairo_fill(cr);
    }
    return out.finish(d->clip);
}
}  // namespace

bool set_update_region(u64 handle, i32 left, i32 top, i32 right, i32 bottom) {
    std::lock_guard guard(lock);
    auto o = find(handle, region_type);
    if (!o || !set_rect(o->rects, left, top, right, bottom)) return false;
    publish_region(*o);
    return true;
}

NTSYS(NtUserWindowFromDC) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(c.arg(0));
    return d ? d->hwnd : 0;
}

bool erase_background(u64 dc, u64 background) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(dc);
    if (!d || !background) return false;
    // WNDCLASS accepts both HBRUSH and COLOR_* + 1.
    if (background <= std::size(system_colors)) background = ((brush | 128) << 16) | (31 + background);
    return pattern(*d, d->clip, 0x00f00021, background);
}

void paint_scrollbars(const WindowInfo& w) {
    ScrollLayout h{}, v{};
    bool horizontal = scroll_layout(w, false, h);
    bool vertical = scroll_layout(w, true, v);
    if (!horizontal && !vertical) return;

    auto dc = acquire_dc(w.hwnd, true);
    if (!dc) return;
    std::lock_guard guard(lock);
    auto d = lookup_dc(dc);
    if (!d) return;
    Raster out(*d);
    // Compare final colors, not intermediate fills: moving a thumb should
    // neither publish the other bar nor damage the client between them.
    auto draw = [&](Box bounds, auto color) {
        auto b = bounds.intersect(d->clip);
        if (b.empty()) return;
        Box dirty{b.r, b.b, b.l, b.t};
        for (auto y = b.t; y < b.b; ++y) {
            auto row = out.at(b.l, y);
            for (auto x = b.l; x < b.r; ++x) {
                auto pixel = swap_rb(system_colors[color(int(x - bounds.l), int(y - bounds.t))]);
                auto& dest = row[x - b.l];
                if ((dest & 0xffffff) == pixel) continue;
                dest = pixel;
                dirty.l = std::min(dirty.l, x);
                dirty.r = std::max(dirty.r, x + 1);
                dirty.t = std::min(dirty.t, y);
                dirty.b = y + 1;
            }
        }
        out.damage(dirty);
    };
    auto bar = [&](const ScrollLayout& s, bool vert) {
        int width = vert ? s.thickness : s.length;
        int height = vert ? s.length : s.thickness;
        draw({s.x, s.y, s.x + width, s.y + height}, [&](int x, int y) {
            int along = vert ? y : x, across = vert ? x : y;
            bool first = along < s.arrow, last = along >= s.length - s.arrow;
            if (!first && !last && (along < s.thumb || along >= s.thumb + s.size))
                return 0; // COLOR_SCROLLBAR
            int len = first || last ? s.arrow : s.size;
            int offset = along - (first ? 0 : last ? s.length - s.arrow : s.thumb);
            // Raised button and thumb, lit from the top left.
            int light = std::min(offset, across);
            int dark = std::min(len - 1 - offset, s.thickness - 1 - across);
            if (!dark) return 21; // COLOR_3DDKSHADOW
            if (!light) return 20; // COLOR_3DHIGHLIGHT
            if (dark == 1) return 16; // COLOR_3DSHADOW
            if (first || last) {
                int radius = std::min(len, s.thickness) / 4;
                int depth = (first ? offset : len - 1 - offset) - (len - radius - 1) / 2;
                if (depth <= radius && std::abs(across - s.thickness / 2) <= depth)
                    return s.max > s.min && !(w.style & 0x08000000) ? 18 : 17;
            }
            return 15; // COLOR_BTNFACE
        });
    };
    if (horizontal) bar(h, false);
    if (vertical) bar(v, true);
    if (horizontal && vertical)
        draw({v.x, h.y, v.x + v.thickness, h.y + h.thickness}, [](int, int) { return 15; });
    remove_object(u32(dc));
}

void paint_child_border(u64 hwnd, int width, int height, int border, u32 exstyle) {
    // A child has no surface of its own. Its window DC includes the frame
    // and is clipped to the client area of every ancestor.
    auto dc = acquire_dc(hwnd, true);
    if (!dc) return;
    std::lock_guard guard(lock);
    auto d = lookup_dc(dc);
    if (!d) return;
    Raster out(*d);
    auto fill = [&](Box box, unsigned index) {
        auto b = d->clip.intersect(box);
        if (b.empty()) return;
        auto pixel = swap_rb(system_colors[index]);
        for (auto y = b.t; y < b.b; ++y) std::fill_n(out.at(b.l, y), b.r - b.l, pixel);
    };
    for (int i = 0; i < border && 2*i < std::min(width, height); ++i) {
        int right = width - i, bottom = height - i;
        unsigned dark = 6, light = 6; // COLOR_WINDOWFRAME
        if ((exstyle & 0x200) && i >= border - 2) { // WS_EX_CLIENTEDGE
            dark = i == border - 2 ? 16 : 21;
            light = i == border - 2 ? 20 : 15;
        } else if (exstyle & 0x20000) { // WS_EX_STATICEDGE
            dark = 16;
            light = 20;
        }
        fill({i, i, right, i+1}, dark);
        fill({i, i+1, i+1, bottom}, dark);
        fill({i+1, bottom-1, right, bottom}, light);
        fill({right-1, i+1, right, bottom-1}, light);
    }
    out.damage(d->clip);
    remove_object(u32(dc));
}

u64 default_control_brush(u64 dc, u32 message) {
    std::lock_guard guard(lock);
    auto d = lookup_dc(dc);
    return d ? control_brush(*d, message) : 0;
}
}  // namespace nt
