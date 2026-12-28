#include <unordered_map>
#include <utility>
#include "boot.hpp"
#include "csr.hpp"
#include "dpi.hpp"
#include "frame_geometry.hpp"
#include "gdi.hpp"
#include "gdi_dc.hpp"
#include "gdi_font.hpp"
#include "gdi_objects.hpp"
#include "gdi_region.hpp"
#include "menu_gdi.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "system_colors.hpp"
#include "vm.hpp"

namespace nt {
namespace gdi_detail {
namespace {
constexpr u32 dc_type = 1, region_type = 4;
constexpr u32 menu_font_slot = message_font_slot + dpi_rows;
struct GdiObject {
    GraphicObject graphic;
    RegionObject shape;
    std::unique_ptr<DC> dc;
    std::unique_ptr<LogFont> font;
    std::unique_ptr<LogFont> system_dpi_font;
};

std::mutex lock;
u32 stock[22];
std::vector<RegionAttr*> free_regions;

// Win11 x64 GDI_HANDLE_ENTRY.
struct Entry {
    u64 object;
    u32 owner;
    u16 unique;
    u8 type, flags;
    u64 encoded;
};
static_assert(sizeof(Entry) == 24);
constexpr u32 slots = 65536;
constexpr u64 metadata = slots * sizeof(Entry);
u64 table;
u8 generations[slots];
u32 cursor = 32;
std::vector<Attr*> free_attrs;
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
}  // namespace

std::lock_guard<std::mutex> lock_gdi() { return std::lock_guard(lock); }
u32 stock_object(u32 id) { return id < std::size(stock) ? stock[id] : 0; }

DC* lookup_dc(u64 h) {
    auto o = find(h, dc_type);
    return o ? o->dc.get() : nullptr;
}

namespace {
LogFont stock_font(u32 id, u32 dpi) {
    if (id == 13) {
        auto f = system_font;
        f.height = font_px(f.height, dpi);
        f.width = font_px(f.width, dpi);
        return f;
    }
    bool fixed = id == 10 || id == 11 || id == 16;
    LogFont f{};
    f.height = -font_px(id == 17 ? 12 : 14, dpi);
    f.weight = 400;
    f.charset = id == 10 ? 255 : 0;
    f.pitch = fixed ? 0x31 : 0x22;
    std::char_traits<char16_t>::copy(f.face, fixed ? u"Courier New" : u"Segoe UI", fixed ? 11 : 8);
    return f;
}

u32 publish(u32 index, u32 unique, GdiObject o) {
    u32 h = index | (unique << 16);
    // NtGdiInit2 returns the cookie. Page alignment makes its rotation zero.
    u64 encoded = o.dc ? reinterpret_cast<u64>(o.dc->attr) ^ table : 0;
    if (o.shape.region) encoded = reinterpret_cast<u64>(o.shape.region) ^ table;
    objects.emplace(h, std::move(o));
    gp<Entry>(table)[index] = {0, (unique & 128) ? 0u : u32(process().pid), u16(unique), u8(unique & 31), 0, encoded};
    return h;
}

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

}  // namespace

GraphicObject* lookup_bitmap(u64 h) {
    auto o = find(h, bitmap);
    return o ? &o->graphic : nullptr;
}

const GraphicObject* lookup_paint(u64 h, u32 type) {
    if (type != pen && type != brush) return nullptr;
    auto o = find(h, type);
    return o ? &o->graphic : nullptr;
}

const LogFont* lookup_font(u64 h, u32 dpi) {
    auto o = find(h, font_type);
    // Static desktop: only stock objects have separate unaware and aware
    // realizations. Explicit LOGFONTs and message rows are already sized.
    if (o && dpi != 96 && o->system_dpi_font) return o->system_dpi_font.get();
    return o ? o->font.get() : nullptr;
}

RegionObject* lookup_region(u64 h) {
    auto o = find(h, region_type);
    return o ? &o->shape : nullptr;
}

u32 create_graphic(u32 type, GraphicObject object) {
    if (type != bitmap && type != brush && type != pen) return 0;
    GdiObject o;
    o.graphic = std::move(object);
    return create(type, std::move(o));
}

u64 create_region(RegionObject shape) {
    auto guard = lock_gdi();
    if (free_regions.empty()) {
        auto base = allocate(kPage);
        if (!base) return shape_error(8);
        for (u64 i = 0; i + sizeof(RegionAttr) <= kPage; i += sizeof(RegionAttr))
            free_regions.push_back(gp<RegionAttr>(base + i));
    }
    shape.region = free_regions.back();
    publish_region(shape);
    GdiObject o;
    o.shape = std::move(shape);
    auto handle = create(region_type, std::move(o));
    if (handle) free_regions.pop_back();
    return handle;
}

bool remove_object(u32 h) {
    auto it = objects.find(h);
    if (it == objects.end()) return false;
    if (h & 0x800000) return true;
    if (auto& d = it->second.dc) free_attrs.push_back(d->attr);
    else if (it->second.shape.region) free_regions.push_back(it->second.shape.region);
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

namespace {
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
}  // namespace gdi_detail

using namespace gdi_detail;

u64 control_font() {
    auto guard = lock_gdi();
    return stock[17]; // DEFAULT_GUI_FONT
}

u64 init_gdi() {
    auto guard = lock_gdi();
    if (table) return table;
    table = allocate(metadata + kPage);
    if (!table) return 0;
    *gp<u64>(process().peb + 0xf8) = table;
    // GdiProcessSetup checks this DEVCAPS flag before initializing the
    // language pack and its script properties used by COMCTL32 v6 Edit.
    *gp<u32>(table + metadata + 0x94) = 1;
    const u32 dpi = system_dpi();
    constexpr u32 colors[] = {white,0xc0c0c0,0x808080,0x404040,0,invalid,white,0,invalid};
    for (unsigned id = 0; id <= 21; ++id) {
        if (id == 9 || id == 20) continue;
        u32 type = id <= 5 || id == 18 ? brush : id <= 8 || id == 19 ? pen :
                   id == 21 ? bitmap : id == 15 ? 8 : font_type;
        GdiObject o;
        if (id <= 8) o.graphic.color = colors[id];
        if (type == bitmap) o.graphic.bits.resize(1);
        if (type == font_type) {
            o.font = std::make_unique<LogFont>(stock_font(id, 96));
            if (dpi != 96) o.system_dpi_font = std::make_unique<LogFont>(stock_font(id, dpi));
        }
        stock[id] = publish(id + 1, type | 128, std::move(o));
        gp<u64>(table + metadata + 0xb0)[id] = stock[id];
    }
    // GetSysColorBrush reads these handles directly from session SERVERINFO.
    for (u32 i = 0; i < std::size(system_colors); ++i) {
        GdiObject o;
        o.graphic.color = system_colors[i];
        publish(32 + i, brush | 128, std::move(o));
    }
    // Win11 LW_BrushInit: alternating 0x55/0xaa rows, expanded with DC colors.
    GdiObject gray;
    gray.graphic.width = gray.graphic.height = 8;
    gray.graphic.monochrome = true;
    gray.graphic.bits.resize(64);
    for (int y = 0; y < 8; ++y)
        for (int x = 0; x < 8; ++x) gray.graphic.bits[y * 8 + x] = (x ^ y) & 1;
    publish(gray_pattern_slot, brush | 128, std::move(gray));
    static_assert(message_font_slot == gray_pattern_slot + 1 && font_type == 10);
    for (u32 row = 0; row < dpi_rows; ++row) {
        GdiObject o;
        o.font = std::make_unique<LogFont>(message_font(row_dpi(row, dpi)));
        publish(message_font_slot + row, font_type | 128, std::move(o));
    }
    // LPK caches linked CJK fallback fonts by HFONT. A measurement at 96
    // must not populate the cache for subsequent native-density drawing.
    for (u32 slot = 0; slot < (dpi == 96 ? 1u : 2u); ++slot) {
        GdiObject menu;
        menu.font = std::make_unique<LogFont>(menu_font(slot ? dpi : 96));
        publish(menu_font_slot + slot, font_type | 128, std::move(menu));
    }
    return table;
}

u64 acquire_dc(u64 hwnd, bool window) {
    DC d{};
    d.dpi = current_dpi();
    if (!hwnd) {
        // A screen DC provides display font metrics and compatible objects.
        // Seamless mode has no writable desktop surface, so its clip is empty.
        d.screen = true;
        auto guard = lock_gdi();
        d.image = stock[21];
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
        if (!depth) d.dpi = w.dpi;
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
                auto guard = lock_gdi();
                d.image = stock[21];
                return new_dc(std::move(d));
            }
            d.target = surface(w.hwnd);
            if (!d.target) return 0;
            Box extent{0,0,d.target->width,d.target->height};
            d.clip = d.clip.intersect(extent.shift(-d.x,-d.y));
            d.screen_x = d.x + w.x;
            d.screen_y = d.y + w.y;
            auto guard = lock_gdi();
            return new_dc(std::move(d));
        }
        d.x += w.x;
        d.y += w.y;
        hwnd = w.parent;
    }
    return 0;
}

u32 acquire_menu_dc(u64 hwnd, bool frame, u32 dpi) {
    auto h = acquire_dc(hwnd, frame);
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    if (!d) return 0;
    d->submit = DC::Submit::MenuOwner;
    d->dpi = dpi;
    d->attr->font = d->selected = stock_font_handle(menu_font_slot + (dpi != 96));
    d->attr->bk_mode = d->attr->opaque = 1; // TRANSPARENT
    return u32(h);
}

void menu_dc_color(u32 h, u32 color) {
    auto guard = lock_gdi();
    if (auto d = lookup_dc(h); d && d->submit == DC::Submit::MenuOwner)
        d->attr->text = d->attr->raw_text = color;
}

void release_menu_dc(u32 h) {
    auto guard = lock_gdi();
    if (auto d = lookup_dc(h); d && d->submit == DC::Submit::MenuOwner) remove_object(h);
}

void clip_dc(u64 h, int l, int t, int r, int b) {
    auto guard = lock_gdi();
    if (auto d = lookup_dc(h)) {
        d->clip = d->clip.intersect({l,t,r,b});
        if (d->submit == DC::Submit::Immediate) d->submit = DC::Submit::EndPaint;
    }
}

bool release_dc(u64 h) {
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    if (!d || d->submit == DC::Submit::MenuOwner || (!d->target && !d->screen)) return false;
    // Publish the paint transaction once, after erase and all GDI operations.
    auto b = d->clip;
    if (d->submit == DC::Submit::EndPaint && !b.empty())
        present(*d->target, b.l+d->x, b.t+d->y, b.r-b.l, b.b-b.t);
    return remove_object(u32(h));
}

NTSYS(NtGdiCreateCompatibleDC) {
    auto guard = lock_gdi();
    auto source = c.arg(0) ? lookup_dc(c.arg(0)) : nullptr;
    if (c.arg(0) && !source) return 0;
    DC d{nullptr, {}, stock[21], 0, 0, {0,0,1,1}};
    d.dpi = source ? source->dpi : current_dpi();
    return new_dc(std::move(d));
}

NTSYS(NtGdiGetDCforBitmap) {
    auto guard = lock_gdi();
    if (!find(c.arg(0), bitmap) || c.arg32(0) == stock[21]) return 0;
    for (const auto& [id, o] : objects)
        if (o.dc && o.dc->image == c.arg32(0)) return id;
    return 0;
}

NTSYS(NtGdiOpenDCW) {
    return c.arg(0) || c.arg(1) || c.arg(2) ? 0 : acquire_dc(0, false);
}

NTSYS(NtGdiSelectBitmap) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    u32 h = c.arg32(1);
    auto o = lookup_bitmap(h);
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

NTSYS(NtGdiHfontCreate) {
    if (c.arg32(1) < sizeof(LogFont) || !AddressSpace::get().readable(c.arg(0), sizeof(LogFont))) return 0;
    GdiObject o;
    o.font = std::make_unique<LogFont>(*gp<LogFont>(c.arg(0)));
    o.font->face[31] = 0;
    auto guard = lock_gdi();
    auto h = create(font_type, std::move(o));
    // GDI32 owns the LOCALFONT passed after the four public creation arguments.
    if (h && c.arg(4)) gp<Entry>(table)[u16(h)].encoded = c.arg(4) ^ table;
    return h;
}

NTSYS(NtGdiDeleteObjectApp) {
    auto guard = lock_gdi();
    return remove_object(c.arg32(0));
}

NTSYS(NtUserWindowFromDC) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    return d ? d->hwnd : 0;
}
}  // namespace nt
