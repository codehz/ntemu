#include <cmath>
#include <unordered_map>
#include "boot.hpp"
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt::gdi_detail {
Raster::Raster(DC& dc) : d(dc) {
    if (d.target) {
        bits = d.target->pixels;
        stride = width = d.target->width;
        height = d.target->height;
    } else {
        auto o = lookup_bitmap(d.image);
        bits = o->dib ? o->dib->pixels : o->bits.data();
        stride = o->dib ? o->dib->stride : o->width;
        width = o->width;
        height = o->height;
    }
}
}  // namespace nt::gdi_detail

namespace nt {
namespace {
using namespace gdi_detail;

// Keep oriented endpoints until sampling: clipping either edge must not
// change the scale or phase.
Box map_blit(const Raster& raster, Box b) {
    auto [l,t] = raster.map(b.l,b.t);
    auto [r,bottom] = raster.map(b.r,b.b);
    return {l,t,r,bottom};
}

Box blit_bounds(Box b) {
    if (b.l > b.r) { std::swap(b.l,b.r); ++b.l; ++b.r; }
    if (b.t > b.b) { std::swap(b.t,b.b); ++b.t; ++b.b; }
    return b;
}

i64 sample_axis(i64 p, i64 d, i64 end, i64 s, i64 last) {
    i64 i = d < end ? p-d : d-p;
    i64 offset = u64(i) * std::abs(last-s) / std::abs(end-d);
    return s < last ? s+offset : s-offset;
}

enum class Transfer { copy, stretch, alpha, key, masked };

struct BlitMask {
    const GraphicObject* image = nullptr;
    i64 x = 0, y = 0;
};

// AC_SRC_ALPHA supplies premultiplied BGRA, not straight RGB. Constant
// alpha scales both the premultiplied channels and the coverage.
u32 source_over(u32 src, u32 dst, u32 blend) {
    u32 opacity = (blend >> 16) & 255;
    if (!(blend >> 24)) src |= 0xff000000;
    u32 rest = 255 - ((src >> 24)*opacity + 127)/255;
    u32 result = 0;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        u32 value = ((src >> shift) & 255)*opacity + ((dst >> shift) & 255)*rest;
        result |= std::min(255u,(value+127)/255) << shift;
    }
    return result;
}

template<class Read>
bool transfer(Raster& out, Box dst, Box src, Box extent, Read read, bool alias,
              Transfer mode, u32 param, RasterOp op, BlitMask mask = {}) {
    if (src.l == src.r || src.t == src.b) return false;
    Box b = blit_bounds(dst).intersect(out.d.clip);
    if (b.empty()) return true;
    Box valid = blit_bounds(src).intersect(extent);
    if (valid.empty()) return true;
    // Snapshot only the touched source area for an overlapping stretch.
    std::vector<u32> saved;
    i64 pitch = valid.r-valid.l;
    if (alias) {
        saved.reserve(pitch*(valid.b-valid.t));
        for (i64 y = valid.t; y < valid.b; ++y)
            for (i64 x = valid.l; x < valid.r; ++x) saved.push_back(read(x,y));
    }
    for (i64 y = b.t; y < b.b; ++y) {
        i64 sy = sample_axis(y,dst.t,dst.b,src.t,src.b);
        if (sy < valid.t || sy >= valid.b) continue;
        for (i64 x = b.l; x < b.r; ++x) {
            if (!out.visible(x,y)) continue;
            i64 sx = sample_axis(x,dst.l,dst.r,src.l,src.r);
            if (sx < valid.l || sx >= valid.r) continue;
            bool set = true;
            if (mask.image) {
                auto index = (mask.y + y-dst.t)*mask.image->width + mask.x + x-dst.l;
                set = mask.image->bits[index] != 0;
            }
            u32 p = alias ? saved[(sy-valid.t)*pitch + sx-valid.l] : read(sx,sy);
            if (mode == Transfer::key && (p & white) == param) continue;
            u32& dest = *out.at(x,y);
            dest = mode == Transfer::alpha ? source_over(p,dest,param) :
                   op.apply(x-out.d.attr->brush_x,y-out.d.attr->brush_y,p,dest,set);
        }
    }
    out.damage(b);
    return true;
}

bool dc_transfer(Call& c, Transfer mode) {
    auto guard = lock_gdi();
    auto dst = lookup_dc(c.arg(0));
    if (!dst) return false;
    Box d = blit_box(c);
    bool copy = mode == Transfer::copy || mode == Transfer::masked;
    BlitMask mask;
    u32 param = c.arg32(mode == Transfer::masked ? 11 : copy ? 8 : 10);
    RasterOp op{0xcc,0xcc};
    if (mode == Transfer::masked) {
        mask = {lookup_bitmap(c.arg(8)), i32(c.arg32(9)), i32(c.arg32(10))};
        op = {u8(param >> 16),u8(param >> 24)};
        if (!mask.image || !mask.image->monochrome || mask.image->dib ||
            mask.x < 0 || mask.y < 0) return false;
    } else if (copy || mode == Transfer::stretch) {
        op = {u8(param >> 16),u8(param >> 16)};
        if (!op.needs_source()) return pattern(*dst,blit_bounds(d),param,dst->attr->brush);
    } else if (mode == Transfer::key) param = swap_rb(param);
    // Win11 COMCTL32 sets bit 7 of BlendFlags on image-list source-over draws.
    else if (param & 0xfe007fff) return false;
    if (!realize_brush(op,*dst,dst->attr->brush)) return false;
    Raster out(*dst);
    d = map_blit(out,d);
    if (mask.image && (d.empty() || mask.x+d.r-d.l > mask.image->width ||
                       mask.y+d.b-d.t > mask.image->height || mask.image->bits.data() == out.bits)) return false;
    if (!op.needs_source())
        return transfer(out,d,d,d,[](i64,i64) { return 0u; },false,mode,param,op,mask);
    auto src = lookup_dc(c.arg(5));
    if (!src) return false;
    i64 x = i32(c.arg32(6)), y = i32(c.arg32(7));
    Box logical = blit_box(c);
    Box s{x,y,x+(copy ? logical.r-logical.l : i32(c.arg32(8))),y+(copy ? logical.b-logical.t : i32(c.arg32(9)))};
    if ((mode == Transfer::alpha || mode == Transfer::key) && (s.empty() || d.empty())) return false;
    Raster in(*src);
    s = map_blit(in,s);
    Box extent{0,0,in.width,in.height};
    extent = extent.shift(-src->x,-src->y);
    bool overlap = in.bits == out.bits && !blit_bounds(s).shift(src->x-dst->x,src->y-dst->y)
                                          .intersect(blit_bounds(d)).empty();
    if (mode == Transfer::alpha && (overlap || s.l < extent.l || s.r > extent.r ||
                                    s.t < extent.t || s.b > extent.b)) return false;
    auto source = lookup_bitmap(src->image);
    auto target = lookup_bitmap(dst->image);
    bool expand = source && source->monochrome && (!target || !target->monochrome);
    if (!mask.image && !expand && !dst->mapping.clip && op.foreground == 0xcc && (copy || mode == Transfer::stretch) && !d.empty() &&
        d.r-d.l == s.r-s.l && d.b-d.t == s.b-s.t) {
        i64 dx = s.l-d.l, dy = s.t-d.t;
        Box b = d.intersect(dst->clip).intersect(extent.shift(-dx,-dy));
        if (b.empty()) return true;
        bool reverse = overlap && src->y+dy < dst->y;
        for (i64 i = 0; i < b.b-b.t; ++i) {
            i64 row = reverse ? b.b-1-i : b.t+i;
            std::memmove(out.at(b.l,row),in.at(b.l+dx,row+dy),(b.r-b.l)*4);
        }
        out.damage(b);
        return true;
    }
    return transfer(out,d,s,extent,[&](i64 sx, i64 sy) {
        auto p = *in.at(sx,sy);
        return expand ? swap_rb(p ? dst->attr->background : dst->attr->text) : p;
    },overlap,mode,param,op,mask);
}

NTSYS(NtGdiBitBlt) { return dc_transfer(c,Transfer::copy); }
NTSYS(NtGdiMaskBlt) { return dc_transfer(c,Transfer::masked); }
NTSYS(NtGdiStretchBlt) { return dc_transfer(c,Transfer::stretch); }
NTSYS(NtGdiAlphaBlend) { return dc_transfer(c,Transfer::alpha); }
NTSYS(NtGdiTransparentBlt) { return dc_transfer(c,Transfer::key); }

struct DibInput {
    BitmapInfoHeader h;
    const u8* bits;
    int height, stride, first, count;
    const u8* palette;
    u32 colors;

    static bool supported(u16 depth) {
        return depth == 1 || depth == 4 || depth == 8 || depth == 24 || depth == 32;
    }

    bool init(u64 info, u32 info_size, u64 data, u32 data_size, u32 start, u32 lines) {
        auto& vm = AddressSpace::get();
        if (info_size < sizeof(h) || !vm.readable(info,sizeof(h))) return false;
        std::memcpy(&h,gp<void>(info),sizeof(h));
        if (h.size < sizeof(h) || h.size > info_size || h.planes != 1 ||
            h.width <= 0 || h.width > 32767 || !h.height || h.height < -32767 || h.height > 32767 ||
            !supported(h.depth)) return false;
        if (h.compression == 3 && h.depth == 32) {
            constexpr u32 rgb[] = {0xff0000,0xff00,0xff};
            if (info_size < 52 || !vm.readable(info,52) || std::memcmp(gp<void>(info+40),rgb,12)) return false;
        } else if (h.compression) return false;
        if (h.depth == 4 || h.depth == 8) {
            colors = h.used ? h.used : 1u << h.depth;
            if (colors > (1u << h.depth) || colors * 4 > info_size - h.size ||
                !vm.readable(info, u64(h.size) + colors * 4)) return false;
            palette = gp<u8>(info + h.size);
        }
        height = std::abs(h.height);
        if (start >= u32(height) || !lines) return false;
        first = start;
        count = std::min(lines,u32(height)-start);
        stride = ((h.width*h.depth+31)/32)*4;
        u64 bytes = u64(count)*stride;
        if (bytes > data_size || !vm.readable(data,bytes)) return false;
        bits = gp<u8>(data);
        return true;
    }

    u32 pixel(i64 x, i64 y) const {
        i64 line = h.height > 0 ? height-1-y : y;
        if (h.depth == 1) return bits[(line-first)*stride+x/8] & (0x80 >> (x%8)) ? white : 0;
        u32 value = 0;
        if (h.depth == 4 || h.depth == 8) {
            auto row = bits + (line-first)*stride;
            // Packed pixels start in the high nibble. RGBQUAD's fourth byte is reserved.
            u32 index = h.depth == 8 ? row[x] : (row[x/2] >> (x%2 ? 0 : 4)) & 15;
            if (index < colors) std::memcpy(&value, palette + index*4, 3);
            return value;
        }
        std::memcpy(&value,bits+(line-first)*stride + x*(h.depth/8),h.depth/8);
        return value;
    }
};

NTSYS(NtGdiCreateDIBitmapInternal) {
    auto guard = lock_gdi();
    if ((c.arg(0) && !lookup_dc(c.arg(0))) || c.arg32(6)) return 0;
    i32 width = c.arg32(1), height = c.arg32(2);
    if (!(c.arg32(3) & 4)) { // CBM_INIT, distinct from CBM_CREATEDIB (2)
        if (!(c.arg32(3) & 2)) return make_bitmap(width, height, 0);
        if (!AddressSpace::get().readable(c.arg(5), sizeof(BitmapInfoHeader))) return 0;
        auto h = *gp<BitmapInfoHeader>(c.arg(5));
        if (h.planes != 1 || !DibInput::supported(h.depth)) return 0;
        auto handle = make_bitmap(width, height, 0);
        if (handle) lookup_bitmap(handle)->monochrome = h.depth == 1;
        return handle;
    }
    DibInput dib;
    if (!dib.init(c.arg(5), c.arg32(7), c.arg(4), c.arg32(8), 0, invalid) ||
        width != dib.h.width || height != dib.height) return 0;
    auto handle = make_bitmap(width, height, 0);
    if (!handle) return 0;
    auto image = lookup_bitmap(handle);
    image->monochrome = dib.h.depth == 1;
    for (int y = 0; y < height; ++y)
        for (int x = 0; x < width; ++x) image->bits[y*width+x] = dib.pixel(x,y);
    return handle;
}

int dib_transfer(Call& c, bool stretch) {
    auto guard = lock_gdi();
    auto dst = lookup_dc(c.arg(0));
    if (!dst || c.arg32(11)) return 0;
    Box d = blit_box(c);
    i64 x = i32(c.arg32(5)), y = i32(c.arg32(6));
    i64 w = stretch ? i32(c.arg32(7)) : d.r-d.l;
    i64 h = stretch ? i32(c.arg32(8)) : d.b-d.t;
    u32 rop = stretch ? c.arg32(12) : 0xcc0020;
    RasterOp op{u8(rop >> 16),u8(rop >> 16)};
    if (!op.needs_source()) return pattern(*dst,blit_bounds(d),rop,dst->attr->brush) ? std::abs(h) : 0;
    if (!realize_brush(op,*dst,dst->attr->brush)) return 0;
    DibInput dib;
    // Set passes image bytes before header bytes; Stretch reverses them.
    if (!dib.init(c.arg(10),c.arg32(13),c.arg(9),c.arg32(stretch ? 14 : 12),
                  stretch ? 0 : c.arg32(7),stretch ? invalid : c.arg32(8))) return 0;
    i64 top = dib.first;
    if (dib.h.height > 0) {
        top = dib.height-dib.first-dib.count;
        y = dib.height-y-h;
    }
    Box extent{0,top,dib.h.width,top+dib.count};
    Box s{x,y,x+w,y+h};
    Raster out(*dst);
    d = map_blit(out,d);
    auto image = lookup_bitmap(dst->image);
    bool alias = image && image->dib && AddressSpace::get().section_at(c.arg(9)) == image->dib->backing;
    if (!transfer(out,d,s,extent,[&](i64 sx, i64 sy) { return dib.pixel(sx,sy); },alias,Transfer::stretch,0,op)) return 0;
    auto copied = blit_bounds(s).intersect(extent);
    return copied.empty() ? 0 : copied.b-copied.t;
}

NTSYS(NtGdiStretchDIBitsInternal) { return dib_transfer(c,true); }
NTSYS(NtGdiSetDIBitsToDeviceInternal) { return dib_transfer(c,false); }

NTSYS(NtGdiGetDIBitsInternal) {
    auto guard = lock_gdi();
    auto image = lookup_bitmap(c.arg(1));
    auto& vm = AddressSpace::get();
    u64 info = c.arg(5), data = c.arg(4);
    BitmapInfoHeader h;
    // GDI32 passes zero for the optional maximum header size.
    if (!lookup_dc(c.arg(0)) || !image || c.arg32(6) || (c.arg32(8) && c.arg32(8) < sizeof(h)) ||
        !vm.readable(info,sizeof(h)) || !vm.writable(info,sizeof(h))) return 0;
    std::memcpy(&h,gp<void>(info),sizeof(h));
    if (h.size < sizeof(h)) return 0;
    if (!h.depth && !data) {
        h = {sizeof(h),image->width,image->height,1,32,0,u32(image->width*image->height*4),0,0,0,0};
    } else if (h.width != image->width || std::abs(i64(h.height)) != image->height || h.planes != 1 ||
               (h.depth != 24 && h.depth != 32) || h.compression) return 0;
    int bytes = h.depth/8, stride = (bytes*h.width+3) & ~3;
    h.bytes = u32(stride)*image->height;
    std::memcpy(gp<void>(info),&h,sizeof(h));
    if (!data) return image->height;
    u32 start = c.arg32(2);
    if (start >= u32(image->height)) return 0;
    u32 count = std::min(c.arg32(3),u32(image->height)-start);
    if (!count || u64(count)*stride > c.arg32(7) || !vm.writable(data,u64(count)*stride)) return 0;
    u8* dest = gp<u8>(data);
    for (u32 i = 0; i < count; ++i, dest += stride) {
        int y = h.height < 0 ? start+i : image->height-1-start-i;
        const u32* row = image->dib ? image->dib->pixels + y*image->dib->stride : image->bits.data() + y*h.width;
        if (bytes == 4) std::memcpy(dest,row,stride);
        else {
            for (int x = 0; x < h.width; ++x) std::memcpy(dest+3*x,row+x,3);
            std::memset(dest+3*h.width,0,stride-3*h.width);
        }
    }
    return count;
}

// USER32 decodes PE resources and transfers ownership
// of the resulting bitmaps through the Win11 x64 CURSORDATA record.
struct CursorData {
    u64 name, module;
    u16 type, reserved;
    u32 version, flags;
    u16 x, y;
    u64 mask, color;
    u64 variants[4];
    u32 depth, width, double_height;
};
static_assert(offsetof(CursorData, mask) == 0x20 && offsetof(CursorData, width) == 0x54);
struct IconInfo {
    u32 icon, x, y, padding;
    u64 mask, color;
};
struct Icon {
    IconInfo info{};
    int width = 0, height = 0;
    std::vector<u32> mask, color;
    bool alpha = false;
};
std::unordered_map<u64, Icon> icons;

NTSYS(NtUserCreateEmptyCursorObject) {
    auto handle = client().create_cursor();
    if (handle) {
        auto guard = lock_gdi();
        icons.emplace(handle, Icon{});
    }
    return handle;
}

NTSYS(NtUserSetCursorIconDataEx) {
    if (!AddressSpace::get().readable(c.arg(3), sizeof(CursorData))) return 0;
    CursorData data;
    std::memcpy(&data, gp<void>(c.arg(3)), sizeof(data));
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(0));
    auto mask = lookup_bitmap(data.mask), color = lookup_bitmap(data.color);
    if (it == icons.end() || it->second.width || !mask || !color || mask == color ||
        mask->width != color->width || mask->height != 2 * color->height || mask->dib || color->dib ||
        !mask->monochrome || color->monochrome || (data.mask | data.color) & 0x800000) return 0;
    auto& icon = it->second;
    icon.info = {data.type == 3, data.x, data.y, 0, 0, 0};
    icon.width = color->width;
    icon.height = color->height;
    // The internal mask stacks AND and XOR planes. Color icons expose only AND.
    icon.mask.assign(mask->bits.begin(), mask->bits.begin() + color->bits.size());
    icon.color = color->bits;
    icon.alpha = std::any_of(icon.color.begin(), icon.color.end(), [](u32 p) { return p >> 24; });
    remove_object(data.mask);
    remove_object(data.color);
    return 1;
}

NTSYS(NtUserDestroyCursor) {
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(0));
    if ((c.arg32(1) == 1 || it != icons.end()) && client().destroy_cursor(c.arg(0))) {
        if (it != icons.end()) icons.erase(it);
        return 1;
    }
    *gp<u32>(t_self->teb + 0x68) = 1402;
    return 0;
}

NTSYS(NtUserGetIconSize) {
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(0));
    if (it == icons.end() || !it->second.width) return 0;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || !vm.writable(c.arg(3), 4)) return 0;
    *gp<i32>(c.arg(2)) = it->second.width;
    *gp<i32>(c.arg(3)) = it->second.height * 2;
    return 1;
}

NTSYS(NtUserGetIconInfo) {
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(0));
    auto& vm = AddressSpace::get();
    if (it == icons.end() || !vm.writable(c.arg(1), sizeof(IconInfo)) ||
        (c.arg(4) && !vm.writable(c.arg(4), 4))) return 0;
    auto info = it->second.info;
    auto& icon = it->second;
    if (!icon.width) return 0;
    auto clone = [&](const std::vector<u32>& pixels, bool mono) {
        GraphicObject o;
        o.width = icon.width;
        o.height = icon.height;
        o.monochrome = mono;
        o.bits = pixels;
        return create_graphic(bitmap, std::move(o));
    };
    info.mask = clone(icon.mask, true);
    if (!info.mask) return 0;
    info.color = clone(icon.color, false);
    if (!info.color) { remove_object(info.mask); return 0; }
    std::memcpy(gp<void>(c.arg(1)), &info, sizeof(info));
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 32;
    return 1;
}

NTSYS(NtUserDrawIconEx) {
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(3));
    auto dc = lookup_dc(c.arg(0));
    if (!dc || it == icons.end()) return 0;
    auto& icon = it->second;
    if (!icon.width) return 0;
    i64 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    int width = c.arg32(4) ? i32(c.arg32(4)) : icon.width;
    int height = c.arg32(5) ? i32(c.arg32(5)) : icon.height;
    Raster out(*dc);
    auto dst = map_blit(out, {x,y,x+width,y+height});
    auto b = blit_bounds(dst).intersect(dc->clip);
    auto flags = c.arg32(8) & 3;
    for (i64 j = b.t; j < b.b; ++j) {
        auto row = sample_axis(j,dst.t,dst.b,0,icon.height)*icon.width;
        for (i64 i = b.l; i < b.r; ++i) {
            if (!out.visible(i,j)) continue;
            auto k = row + sample_axis(i,dst.l,dst.r,0,icon.width);
            auto& pixel = *out.at(i,j);
            auto p = icon.color[k];
            if (flags == 3 && icon.alpha) pixel = source_over(p,pixel,0x01ff0000);
            else if (flags == 3) pixel = (pixel & icon.mask[k]) ^ p;
            else pixel = flags == 1 ? icon.mask[k] : p;
        }
    }
    out.damage(b);
    return 1;
}

}  // namespace
}  // namespace nt
