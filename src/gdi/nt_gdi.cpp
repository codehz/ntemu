#include "abi/gdi_shared.hpp"
#include "abi/user_shared.hpp"
#include "abi/environment.hpp"
#include <unordered_map>
#include <utility>
#include "boot.hpp"
#include "user/user_view.hpp"
#include "dpi.hpp"
#include "log.hpp"
#include "frame_geometry.hpp"
#include "gdi.hpp"
#include "gdi_dc.hpp"
#include "abi/gdi_font.hpp"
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

using namespace gdi_table;
u64 table;
u8 generations[slots];
u32 cursor = 32;
std::vector<Attr*> free_attrs;
std::unordered_map<u32, GdiObject> objects;
// Earlier lookups in the same call may still reference a replaced slot.
std::vector<decltype(objects)::node_type> retired;

u64 allocate(u64 bytes) {
    u64 p = 0;
    return ok(AddressSpace::get().allocate(p, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) ? p : 0;
}

GdiObject* find(u64 h, u32 type) {
    if ((h >> 16 & 127) != type) return nullptr;
    auto it = objects.find(u32(h));
    // GetSysColorBrush handles survive palette changes, including brushes
    // already selected into a DC. Refresh under the existing GDI lock.
    if (type == brush && h >= 0x900020 && h < gray_pattern_brush && it != objects.end())
        it->second.graphic.color = session_colors()[h - 0x900020];
    return it == objects.end() ? nullptr : &it->second;
}
}  // namespace

std::lock_guard<std::mutex> lock_gdi() {
    lock.lock();
    retired.clear();
    return std::lock_guard(lock, std::adopt_lock);
}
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
    f.charset = id == 10 ? 134 : 0;
    f.pitch = fixed ? 0x31 : 0x22;
    // The zh-CN installation needs an OEM face with double-width glyphs.
    // Use installed fixed faces, not a missing family that maps to Segoe UI.
    auto name = id == 10 ? u"NSimSun" : fixed ? u"Consolas" : u"Segoe UI";
    std::char_traits<char16_t>::copy(f.face, name, std::char_traits<char16_t>::length(name));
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
    for (unsigned n = 32; n < session_start; ++n) {
        u32 index = cursor++;
        if (cursor == session_start) cursor = 32;
        if (gp<Entry>(table)[index].type) continue;
        u32 generation = ++generations[index];
        if (type == region_type) generation &= 127; // Reserve bit 31 for WND shapes.
        return publish(index, type | (generation << 8), std::move(o));
    }
    return 0;
}

// Accessed under the GDI lock. Only live bitmaps retain the section view.
std::unordered_map<u64, std::weak_ptr<SessionView>> session_views;

SectionInfo acquire_bitmap(u32 handle, SessionBitmap& info) {
    // The GDI lock keeps views alive from this snapshot through installation.
    // Reuse scratch storage across all the bitmaps in an atlas.
    constexpr size_t limit = (proto::kMaxPayload - sizeof(handle) - sizeof(u64)) / sizeof(u64);
    static std::vector<u64> cached;
    cached.clear();
    for (auto& [id, view] : session_views) {
        if (!view.expired()) cached.push_back(id);
        if (cached.size() > limit) break;
    }
    if (cached.size() <= limit) return client().acquire_session_bitmap(handle, info, cached);

    // Never truncate the hints: that could transfer an already mapped fd.
    // For an oversized cache retain the two-step, identity-checked lookup.
    SectionInfo section;
    section.status = client().fetch_session_bitmap(handle, info);
    if (!ok(section.status)) return section;
    auto it = session_views.find(info.section_id);
    if (it != session_views.end() && !it->second.expired()) return section;
    return client().acquire_session_bitmap(handle, info, {}, info.section_id);
}

std::shared_ptr<SessionView> session_view(const SessionBitmap& info, int fd, u64 size, bool shared) {
    auto it = session_views.find(info.section_id);
    if (it != session_views.end()) {
        if (auto view = it->second.lock()) return view;
    }
    std::erase_if(session_views, [](const auto& item) { return item.second.expired(); });
    if (fd < 0) return {};
    struct stat sb{};
    void* data = MAP_FAILED;
    if (!fstat(fd, &sb) && sb.st_size > 0 && size <= u64(sb.st_size)) {
        // A consumer may select a public bitmap but cannot modify the publisher's atlas.
        data = mmap(nullptr, size, PROT_READ | PROT_WRITE, shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
    }
    if (data == MAP_FAILED) return {};
    auto view = std::make_shared<SessionView>();
    view->id = info.section_id;
    view->size = size;
    view->data = data;
    session_views[view->id] = view;
    return view;
}

bool session_image(GraphicObject& image, const SessionBitmap& info, int fd, u64 size, bool shared) {
    if (!info.section_id || info.bpp != 32 || info.offset > UINT32_MAX || (info.offset & 3) ||
        !valid_dib_size(info.width, info.height)) return false;
    i32 height = std::abs(info.height);
    u32 bytes = info.width * height * 4;
    auto view = session_view(info, fd, size, shared);
    if (!view || info.offset + bytes > view->size) return false;
    image.width = info.width;
    image.height = height;
    image.dib = std::make_unique<DibStorage>();
    auto& dib = *image.dib;
    dib.session = std::move(view);
    dib.desc.offset = u32(info.offset);
    dib.desc.bitmap = {0, info.width, height, info.width * 4, 1, 32, 0, 0};
    dib.desc.header = {40, info.width, info.height, 1, 32, 3, bytes, 0, 0, 0, 0};
    dib.desc.masks[0] = 0xff0000;
    dib.desc.masks[1] = 0xff00;
    dib.desc.masks[2] = 0xff;
    dib.pixels = static_cast<u32*>(dib.session->data) + info.offset / 4;
    dib.stride = info.width;
    if (info.height > 0) {
        dib.pixels += (height - 1) * info.width;
        dib.stride = -info.width;
    }
    return true;
}

// GDI32FULL builds the same first six arguments as NtGdiCreateDIBSection,
// but no output pointer. UXTHEME passes BI_BITFIELDS with XRGB masks.
NTSYS(NtGdiCreateSessionMappedDIBSection) {
    u64 ptr = c.arg(3);
    u32 size = c.arg32(5);
    if (c.arg32(4) || size < 40 || !AddressSpace::get().readable(ptr, 40)) return 0;
    BitmapInfoHeader h;
    std::memcpy(&h, gp<void>(ptr), sizeof(h));
    if (h.size < 40 || h.size > size || h.planes != 1) return 0;
    if (h.compression == 3) {
        constexpr u32 masks[] = {0xff0000, 0xff00, 0xff};
        if (size < 52 || !AddressSpace::get().readable(ptr, 52) ||
            std::memcmp(gp<void>(ptr + 40), masks, sizeof(masks))) return 0;
    } else if (h.compression) return 0;
    NTSTATUS status;
    auto section = ref_as<SectionImage>(c.arg(1), ObjType::Section, status);
    if (!section || section->image || section->fd < 0) return 0;
    auto guard = lock_gdi();
    if (c.arg(0) && !lookup_dc(c.arg(0))) return 0;
    SessionBitmap info{section->server_obj, c.arg32(2), h.width, h.height, h.depth};
    GraphicObject o;
    bool shared = section->prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE);
    if (!session_image(o, info, section->fd, section->size, shared)) return 0;
    o.dib->backing = section;
    o.dib->desc.section = c.arg(1);
    return create_graphic(bitmap, std::move(o));
}

bool bitmap_selected(u32 h) {
    for (auto& [id, obj] : objects) {
        if (!obj.dc) continue;
        if (obj.dc->image == h) return true;
        for (const auto& saved : obj.dc->saved) if (saved.image == h) return true;
    }
    return false;
}

void install_session(u32 handle, GdiObject o) {
    u16 index = u16(handle);
    auto& entry = gp<Entry>(table)[index];
    if (entry.type) {
        u32 previous = (u32(entry.unique) << 16) | index;
        if (!bitmap_selected(previous)) retired.push_back(objects.extract(previous));
    }
    publish(index, handle >> 16, std::move(o));
}

NTSYS(NtGdiSetBitmapAttributes) {
    auto guard = lock_gdi();
    u32 h = c.arg32(0);
    auto o = find(h, bitmap);
    if (!o || c.arg32(1) > 1) return 0;
    if (!c.arg32(1) || (h & 0x800000)) return h;
    auto& dib = o->graphic.dib;
    if (!dib || !dib->session || bitmap_selected(h)) return 0;
    auto& header = dib->desc.header;
    SessionBitmap info{dib->session->id, dib->desc.offset, header.width, header.height, header.depth};
    u32 handle;
    if (!ok(client().publish_session_bitmap(info, handle))) return 0;
    install_session(handle, std::move(*o));
    objects.erase(h);
    gp<Entry>(table)[u16(h)] = {};
    return handle;
}

NTSYS(NtGdiClearBitmapAttributes) {
    auto guard = lock_gdi();
    u32 h = c.arg32(0);
    auto image = lookup_bitmap(h);
    if (!image || c.arg32(1) > 1) return 0;
    if (!c.arg32(1) || !(h & 0x800000)) return h;
    if (!image->dib || !image->dib->session || !image->dib->backing || bitmap_selected(h)) return 0;
    u32 local = create(bitmap, {});
    if (!local) return 0;
    if (!ok(client().clear_session_bitmap(h))) {
        objects.erase(local);
        gp<Entry>(table)[u16(local)] = {};
        return 0;
    }
    objects.at(local).graphic = std::move(*image);
    objects.erase(h);
    gp<Entry>(table)[u16(h)] = {};
    return local;
}

}  // namespace

GraphicObject* lookup_bitmap(u64 h) {
    auto o = find(h, bitmap);
    if (!table || u16(h) < session_start || u8(h >> 16) != (bitmap | 128))
        return o ? &o->graphic : nullptr;
    // Owners clear synchronously. Imported entries can be revoked remotely;
    // validate the generation without transferring a descriptor on hits.
    if (o && o->graphic.dib->backing) return &o->graphic;
    SessionBitmap info;
    if (o) {
        if (ok(client().fetch_session_bitmap(u32(h), info))) return &o->graphic;
        if (bitmap_selected(u32(h))) return &o->graphic;
        auto& entry = gp<Entry>(table)[u16(h)];
        if (entry.unique == u16(h >> 16)) entry = {};
        retired.push_back(objects.extract(u32(h)));
        return nullptr;
    }
    auto section = acquire_bitmap(u32(h), info);
    if (!ok(section.status)) return nullptr;
    GdiObject obj;
    bool mapped = session_image(obj.graphic, info, section.fd, section.size, false);
    if (section.fd >= 0) close(section.fd);
    if (!mapped) return nullptr;
    LOG_TRACE("[theme] import bitmap=%x size=%dx%d", u32(h), obj.graphic.width, obj.graphic.height);
    install_session(u32(h), std::move(obj));
    return &objects.at(u32(h)).graphic;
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
    if (auto& d = it->second.dc) {
        if (d->paint_cookie) finish_surface(*d->target, SurfaceUpdate::Abort, d->paint_cookie);
        if (d->owned_region && lookup_region(d->owned_region)) remove_object(d->owned_region);
        free_attrs.push_back(d->attr);
    } else if (it->second.shape.region) free_regions.push_back(it->second.shape.region);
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
    // GetDCDpiScaleValue is an extra bitmap multiplier, not LOGPIXELSX.
    // Zero makes UxTheme compare every image threshold against zero.
    a.dpi_scale = 1;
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
    *gp<u64>(process().peb + peb::GdiSharedHandleTable) = table;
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
    const auto& system_colors = session_colors();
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
    return table;
}

void DC::intersect_system_region(FrameClip region) {
    if (!region || clip.empty()) return;
    if (region->empty()) clip = {};
    else if (region->size() == 1) {
        auto r = region->front();
        clip = clip.intersect({r.left, r.top, r.right, r.bottom});
    } else if (!system_region) system_region = std::move(region);
    else {
        auto both = std::make_shared<Region>();
        if (!combine_regions(*both, *system_region, *region, 1)) clip = {};
        system_region = std::move(both);
    }
}

// WS_CLIPSIBLINGS excludes windows above this child, including when a
// descendant obtains a DC. Keep this separate from the app's SelectClipRgn.
static void exclude_siblings(const DC& d, const WindowInfo& w, Region& covered) {
    auto view = user_view();
    if (!view) return;
    const auto& child = view->windows[u16(w.hwnd)];
    if (child.handle != w.hwnd) return;
    auto origin = child.window;
    auto cover = [&](Box box) {
        auto b = box.shift(-d.x - origin.left, -d.y - origin.top).intersect(d.clip);
        if (!b.empty()) covered.push_back({i32(b.l), i32(b.t), i32(b.r), i32(b.b)});
    };
    // The shared links are desktop offsets. Bound the walk across concurrent
    // reorders and only fetch a separate region for a shaped sibling.
    auto link = child.previous;
    for (u32 n = 0; link && n < UserShared::capacity; ++n) {
        auto index = (link - offsetof(UserShared, windows)) / sizeof(UserWindow);
        if (index >= UserShared::capacity) break;
        const auto& sibling = view->windows[index];
        if (sibling.self != link || sibling.parent != child.parent) break;
        link = sibling.previous;
        if (!(sibling.style & 0x10000000)) continue;
        if (sibling.shape) {
            WindowRequest req{WindowOp::Lookup};
            req.window.hwnd = sibling.handle;
            auto shape = client().window(req);
            auto r = sibling.window;
            for (auto part : shape.window.region)
                cover(Box{part.left, part.top, part.right, part.bottom}.shift(r.left, r.top));
        } else {
            auto r = sibling.window;
            cover({r.left, r.top, r.right, r.bottom});
        }
    }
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
    Region covered;
    bool hidden_child = false;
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
        if (w.parent && !(w.style & 0x10000000)) hidden_child = true;
        if (!hidden_child && w.parent && (w.style & 0x04000000)) exclude_siblings(d, w, covered);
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
            // A hidden page's children still get DCs and consume pending
            // paints, but cannot write into a visible top-level surface.
            // Hidden roots retain their offscreen backing store.
            if (hidden_child && (w.style & 0x10000000)) d.clip = {};
            if (!covered.empty() && !d.clip.empty()) {
                auto b = d.clip;
                auto visible = std::make_shared<Region>();
                if (!combine_regions(*visible, {{i32(b.l), i32(b.t), i32(b.r), i32(b.b)}}, covered, 4)) return 0;
                d.intersect_system_region(std::move(visible));
            }
            auto guard = lock_gdi();
            return new_dc(std::move(d));
        }
        d.x += w.x;
        d.y += w.y;
        hwnd = w.parent;
    }
    return 0;
}

static void set_menu_font(DC* d, u32 dpi) {
    // LPK caches linked faces by HFONT. Use the matching desktop font row
    // rather than reusing a primary-monitor realization after a DPI change.
    u32 row = 0;
    if (dpi >= 96 && dpi % 24 == 0 && dpi / 24 - 3 < dpi_rows) row = dpi / 24 - 3;
    d->attr->font = d->selected = stock_font_handle(message_font_slot + row);
    d->attr->bk_mode = d->attr->opaque = 1; // TRANSPARENT
}

u32 acquire_menu_dc(u64 hwnd, bool frame, u32 dpi) {
    auto h = acquire_dc(hwnd, frame);
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    if (!d) return 0;
    d->submit = DC::Submit::MenuOwner;
    d->dpi = dpi;
    set_menu_font(d, dpi);
    return u32(h);
}

// PaintMenuBar borrows UxTheme's DC. Keep its font referenced and preserve
// the caller's clip, text flags and selected objects across UAH callbacks.
u32 begin_menu_dc(u32 h, u32 dpi) {
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    auto level = save_dc(d);
    if (level) set_menu_font(d, dpi);
    return level;
}

void end_menu_dc(u32 h, u32 level) {
    auto guard = lock_gdi();
    restore_dc(lookup_dc(h), level);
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

QueueReply begin_dc_paint(u64 h) {
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    if (!d) return {};
    QueueRequest req{QueueOp::BeginPaint};
    req.msg.hwnd = d->hwnd;
    if (d->target) {
        req.msg.wparam = d->target->hwnd;
        req.msg.lparam = d->target->generation;
    }
    auto reply = client().user_queue(req);
    if (ok(reply.status)) d->paint_cookie = reply.msg.cookie;
    return reply;
}

void clip_dc(u64 h, const FrameClip& clip) {
    if (!clip) return;
    auto guard = lock_gdi();
    if (auto d = lookup_dc(h)) d->intersect_system_region(clip);
}

void clip_dc(u64 h, int l, int t, int r, int b) {
    auto guard = lock_gdi();
    if (auto d = lookup_dc(h)) {
        d->clip = d->clip.intersect({l,t,r,b});
        if (d->submit == DC::Submit::Immediate) d->submit = DC::Submit::EndPaint;
    }
}

bool release_dc(u64 h, bool end_paint) {
    auto guard = lock_gdi();
    auto d = lookup_dc(h);
    if (!d || d->submit == DC::Submit::MenuOwner || (!d->target && !d->screen)) return false;
    // Publish the paint transaction once, after erase and all GDI operations.
    auto b = d->clip;
    if (d->paint_cookie) {
        if (end_paint) finish_surface(*d->target, d->painted ? SurfaceUpdate::End : SurfaceUpdate::EndEmpty,
                                      std::exchange(d->paint_cookie, 0));
    } else if (d->target && d->submit == DC::Submit::EndPaint && !b.empty())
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
