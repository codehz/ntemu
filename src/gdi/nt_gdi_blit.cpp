#include "abi/environment.hpp"
#include "abi/user_shared.hpp"
#include "user/user_view.hpp"
#include <cmath>
#include <unordered_map>
#include "boot.hpp"
#include "gdi_objects.hpp"
#include "cursor.hpp"
#include "gdi_raster.hpp"
#include "menu_gdi.hpp"
#include "raster_color.hpp"
#include "raster_clip.hpp"
#include "stretch.hpp"
#include "raster_effects.hpp"
#include "inverse_palette.hpp"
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

enum class Transfer { copy, stretch, alpha, key, masked };

struct BlitMask {
    const GraphicObject* image = nullptr;
    i64 x = 0, y = 0;
};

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
    ScanClip clip{out.d.mask()};
    for (i64 y = b.t; y < b.b; ++y) {
        i64 sy = sample_axis(y,dst.t,dst.b,src.t,src.b);
        if (sy < valid.t || sy >= valid.b) continue;
        clip.row(y,b.l,b.r,false,[&](i64 left, i64 right) {
            for (i64 x = left; x < right; ++x) {
                i64 sx = sample_axis(x,dst.l,dst.r,src.l,src.r);
                if (sx < valid.l || sx >= valid.r) continue;
                bool set = true;
                if (mask.image) {
                    auto index = (mask.y + y-dst.t)*mask.image->width + mask.x + x-dst.l;
                    set = mono_bit(mask.image->bits[index]);
                }
                u32 p = alias ? saved[(sy-valid.t)*pitch + sx-valid.l] : read(sx,sy);
                if (mode == Transfer::key) {
                    if (transparent_key(p,param)) continue;
                    p &= white;
                }
                u32& dest = *out.at(x,y);
                dest = mode == Transfer::alpha ? source_over(p,dest,param) :
                       op.apply(x-out.d.attr->brush_x,y-out.d.attr->brush_y,p,dest,set);
            }
        });
    }
    out.damage(b);
    return true;
}

bool dc_transfer(Call& c, Transfer mode) {
    auto guard = lock_gdi();
    auto dst = lookup_dc(c.arg(0));
    if (!dst) return false;
    Box logical = blit_box(c);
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
        if (!op.needs_source()) return pattern(*dst,blit_bounds(logical),param,dst->attr->brush);
    } else if (mode == Transfer::key) param = swap_rb(param);
    // Win11 COMCTL32 sets bit 7 of BlendFlags on image-list source-over draws.
    else if (param & 0xfe007fff) return false;
    if (!realize_brush(op,*dst,dst->attr->brush)) return false;
    Raster out(*dst);
    Box d = map_blit(out,logical);
    if (mask.image && (d.empty() || mask.x+d.r-d.l > mask.image->width ||
                       mask.y+d.b-d.t > mask.image->height || mask.image->bits.data() == out.bits)) return false;
    if (!op.needs_source())
        return transfer(out,d,d,d,[](i64,i64) { return 0u; },false,mode,param,op,mask);
    auto src = lookup_dc(c.arg(5));
    if (!src) return false;
    i64 x = i32(c.arg32(6)), y = i32(c.arg32(7));
    Box s{x,y,x+(copy ? logical.r-logical.l : i32(c.arg32(8))),y+(copy ? logical.b-logical.t : i32(c.arg32(9)))};
    if ((mode == Transfer::alpha || mode == Transfer::key) && (s.empty() || logical.empty())) return false;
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
    // Color -> monochrome maps only the source DC background to a set bit.
    // ImageList_AddMasked then blits this mask back onto the color strip.
    bool reduce = target && target->monochrome && (!source || !source->monochrome) &&
                  (copy || mode == Transfer::stretch);
    bool shared = source && target && source != target && source->dib && target->dib &&
                  source->dib->backing == target->dib->backing;
    if (!shared && !mask.image && !expand && !reduce && op.foreground == 0xcc &&
        (copy || mode == Transfer::stretch) && !d.empty() &&
        d.r-d.l == s.r-s.l && d.b-d.t == s.b-s.t) {
        i64 dx = s.l-d.l, dy = s.t-d.t;
        Box b = d.intersect(dst->clip).intersect(extent.shift(-dx,-dy));
        if (b.empty()) return true;
        ScanClip clip{dst->mask()};
        clip.copy(out.at(b.l,b.t),out.stride,in.at(b.l+dx,b.t+dy),in.stride,b.l,b.t,b.r,b.b,
                  overlap && src->x+dx < dst->x,overlap && src->y+dy < dst->y);
        out.damage(b);
        return true;
    }
    u32 background = reduce ? swap_rb(src->attr->background) : 0;
    return transfer(out,d,s,extent,[&](i64 sx, i64 sy) {
        auto p = *in.at(sx,sy);
        if (reduce) return (p & white) == background ? white : 0u;
        return expand ? swap_rb(mono_bit(p) ? dst->attr->background : dst->attr->text) : p;
    },overlap || shared,mode,param,op,mask);
}

NTSYS(NtGdiBitBlt) { return dc_transfer(c,Transfer::copy); }
NTSYS(NtGdiMaskBlt) { return dc_transfer(c,Transfer::masked); }
NTSYS(NtGdiStretchBlt) { return dc_transfer(c,Transfer::stretch); }
NTSYS(NtGdiAlphaBlend) { return dc_transfer(c,Transfer::alpha); }
NTSYS(NtGdiTransparentBlt) { return dc_transfer(c,Transfer::key); }

bool direct_format(PixelFormat& format, const BitmapInfoHeader& h, u64 info, u32 limit) {
    format = {h.depth};
    if (!h.compression) return true; // BI_RGB defaults to RGB555 for 16-bit DIBs.
    if (h.compression != 3 || (h.depth != 16 && h.depth != 32) || limit < 52 ||
        !AddressSpace::get().readable(info,52)) return false;
    u32 masks[3];
    std::memcpy(masks,gp<void>(info+40),12);
    if (h.depth == 32) return masks[0] == 0xff0000 && masks[1] == 0xff00 && masks[2] == 0xff;
    format.rgb565 = masks[0] == 0xf800 && masks[1] == 0x7e0;
    return masks[2] == 31 && (format.rgb565 || (masks[0] == 0x7c00 && masks[1] == 0x3e0));
}

struct DibInput {
    BitmapInfoHeader h;
    const u8* bits;
    int height, stride, first, count;
    PixelFormat format;

    static bool supported(u16 depth) {
        return depth == 1 || depth == 4 || depth == 8 || depth == 16 || depth == 24 || depth == 32;
    }

    bool init(u64 info, u32 info_size, u64 data, u32 data_size, u32 start, u32 lines) {
        auto& vm = AddressSpace::get();
        if (info_size < sizeof(h) || !vm.readable(info,sizeof(h))) return false;
        std::memcpy(&h,gp<void>(info),sizeof(h));
        if (h.size < sizeof(h) || h.size > info_size || h.planes != 1 ||
            h.width <= 0 || !h.height || h.height == INT32_MIN || !supported(h.depth)) return false;
        if (!direct_format(format,h,info,info_size)) return false;
        if (h.depth <= 8) {
            format.colors = h.used ? h.used : 1u << h.depth;
            if (format.colors > (1u << h.depth) || format.colors*4 > info_size-h.size ||
                !vm.readable(info,u64(h.size)+format.colors*4)) return false;
            format.palette = gp<u8>(info+h.size);
        }
        height = std::abs(h.height);
        if (start >= u32(height) || !lines) return false;
        first = start;
        count = std::min(lines,u32(height)-start);
        // A partial upload need not fit in a single allocated bitmap. Bound
        // the supplied rows separately from the image's full height.
        if (!valid_bitmap_size(h.width, count)) return false;
        stride = ((i64(h.width)*h.depth+31)/32)*4;
        u64 bytes = u64(count)*stride;
        if (bytes > data_size || !vm.readable(data,bytes)) return false;
        bits = gp<u8>(data);
        return true;
    }

    u32 pixel(i64 x, i64 y) const {
        i64 line = h.height > 0 ? height-1-y : y;
        return format.read(bits+(line-first)*stride,x);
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
        for (int x = 0; x < width; ++x) {
            // A monochrome DDB retains bits, not the input DIB's RGB colors.
            int row = dib.h.height > 0 ? height-1-y : y;
            image->bits[y*width+x] = image->monochrome ?
                PixelFormat::index(dib.bits+row*dib.stride,x,1)*white : dib.pixel(x,y);
        }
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

// GetDIBits synthesizes a table for a true-color source; callers do not
// provide one. Use a fixed 3:3:2 cube until system palettes are available.
const auto& indexed_colors() {
    static const auto table = [] {
        std::array<u32,256> colors;
        for (unsigned i = 0; i < colors.size(); ++i)
            colors[i] = ((i>>5)*255/7 << 16) | (((i>>2)&7)*255/7 << 8) | (i&3)*85;
        return colors;
    }();
    return table;
}

const InversePalette& indexed_inverse() {
    static const auto inverse = [] {
        auto colors = indexed_colors();
        for (auto& color : colors) color = swap_rb(color);
        InversePalette result;
        result.build(colors.data(),colors.size());
        return result;
    }();
    return inverse;
}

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
               (h.depth != 8 && h.depth != 16 && h.depth != 24 && h.depth != 32)) return 0;
    PixelFormat format;
    if (!direct_format(format,h,info,c.arg32(8) ? c.arg32(8) : invalid)) return 0;
    if (h.depth == 8) {
        constexpr u32 size = 256*sizeof(u32);
        if (h.size != sizeof(h) || (h.used && h.used != 256) ||
            (c.arg32(8) && c.arg32(8) < h.size+size) || !vm.writable(info,h.size+size)) return 0;
        std::memcpy(gp<void>(info+h.size),indexed_colors().data(),size);
        h.used = 256;
    }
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
            if (bytes == 1) {
                auto& inverse = indexed_inverse();
                for (int x = 0; x < h.width; ++x) dest[x] = inverse.lookup(row[x]);
            } else for (int x = 0; x < h.width; ++x) format.write(dest,x,row[x]);
            std::memset(dest+bytes*h.width,0,stride-bytes*h.width);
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
    u32 reserved2, frames, steps;
    u64 frame_data, sequence_offset, rate_offset, reserved3;
};
static_assert(offsetof(CursorData, mask) == 0x20 && offsetof(CursorData, width) == 0x54);
static_assert(offsetof(CursorData, frames) == 0x60 && sizeof(CursorData) == 0x88);
struct IconInfo {
    u32 icon, x, y, padding;
    u64 mask, color;
};
struct Icon {
    IconInfo info{};
    int width = 0, height = 0;
    std::vector<u32> mask, color;
    bool alpha = false;
    bool frame = false;
    std::unique_ptr<CursorSequence> animation;
};
std::unordered_map<u64, Icon> icons;

constexpr u32 premultiply_icon(u32 p);

NTSYS(NtUserCreateEmptyCursorObject) {
    auto handle = client().create_cursor();
    if (handle) {
        auto guard = lock_gdi();
        icons.emplace(handle, Icon{});
    }
    return handle;
}

// Win11 USER32 builds one temporary block: HCURSORs, DWORD rates, then
// DWORD frame indices. Neither the block nor its string arguments survive
// NtUserSetCursorIconDataEx. Only the parent owns the child handles.
bool install_animation(u64 handle, Icon& icon, const CursorData& data) {
    if (data.type != 1 || !CursorSequence::valid_counts(data.frames, data.steps) ||
        data.rate_offset != data.frames * 8 || data.sequence_offset != data.rate_offset + data.steps * 4 ||
        !AddressSpace::get().readable(data.frame_data, (data.frames + data.steps) * 8)) return false;
    auto sequence = std::make_unique<CursorSequence>();
    sequence->frames.resize(data.frames);
    std::memcpy(sequence->frames.data(), gp<void>(data.frame_data), data.rate_offset);
    for (auto frame : sequence->frames) {
        auto it = icons.find(frame);
        if (it == icons.end() || !it->second.frame) return false;
    }
    sequence->steps.reserve(data.steps);
    for (u32 i = 0; i < data.steps; ++i) {
        CursorSequence::Step step;
        std::memcpy(&step.frame, gp<void>(data.frame_data + data.sequence_offset + i * 4), 4);
        std::memcpy(&step.jiffies, gp<void>(data.frame_data + data.rate_offset + i * 4), 4);
        if (step.frame >= data.frames) return false;
        sequence->steps.push_back(step);
    }
    if (!client().publish_animation(handle, *sequence)) return false;
    icon.animation = std::move(sequence);
    return true;
}

auto icon_step(u64 handle, u32 step) {
    auto it = icons.find(handle);
    if (it == icons.end() || !it->second.animation) return it;
    auto& a = *it->second.animation;
    if (step >= a.steps.size()) return icons.end();
    return icons.find(a.frames[a.steps[step].frame]);
}

NTSYS(NtUserGetCursorFrameInfo) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || !vm.writable(c.arg(3), 4)) return 0;
    auto guard = lock_gdi();
    u64 frame = c.arg(0);
    u32 rate = 0, count = 1;
    if (auto it = icons.find(frame); it != icons.end()) {
        if (auto& a = it->second.animation) {
            u32 index = c.arg32(1);
            if (index >= a->steps.size()) return 0;
            auto step = a->steps[index];
            rate = step.jiffies;
            count = a->steps.size();
            frame = a->frames[step.frame];
        } else if (!it->second.width) return 0;
    } else {
        auto view = user_view();
        if (!frame || !view || std::none_of(std::begin(view->icons), std::end(view->icons),
                [frame](const auto& icon) { return icon.handle == frame; })) return 0;
    }
    std::memcpy(gp<void>(c.arg(2)), &rate, 4);
    std::memcpy(gp<void>(c.arg(3)), &count, 4);
    return frame;
}

NTSYS(NtUserSetCursorIconDataEx) {
    if (!AddressSpace::get().readable(c.arg(3), sizeof(CursorData))) return 0;
    CursorData data;
    std::memcpy(&data, gp<void>(c.arg(3)), sizeof(data));
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(0));
    if (it == icons.end() || it->second.width || it->second.animation) return 0;
    if (data.flags & 8) return install_animation(c.arg(0), it->second, data);
    auto mask = lookup_bitmap(data.mask), color = lookup_bitmap(data.color);
    if ((data.type != 1 && data.type != 3) ||
        !mask || mask->dib || !mask->monochrome || (mask->height & 1) ||
        (data.mask | data.color) & 0x800000) return 0;
    int width = mask->width, height = mask->height / 2;
    if (width <= 0 || height <= 0 || data.width != u32(width) || data.double_height != u32(mask->height)) return 0;
    if (data.color && (!color || mask == color || color->dib || color->monochrome ||
                       width != color->width || height != color->height)) return 0;
    size_t count = size_t(width) * height;
    if (mask->bits.size() != 2 * count || (color && color->bits.size() != count)) return 0;
    bool alpha = color && std::any_of(color->bits.begin(), color->bits.end(), [](u32 p) { return p >> 24; });
    bool frame = data.flags & 0x40;
    if (data.type == 1 || frame) {
        if (u32(width) > cursor_max_side || u32(height) > cursor_max_side || data.x >= width || data.y >= height)
            return 0;
        // Preserve the original planes for GetIconInfo and DrawIconEx. Host
        // cursors have no destination XOR; represent inversion as white.
        std::vector<u32> pixels(count);
        for (size_t i = 0; i < count; ++i) {
            u32 p = color ? color->bits[i] : mask->bits[count + i];
            if (alpha) pixels[i] = premultiply_icon(p);
            else if (!mono_bit(mask->bits[i]) || mono_bit(p)) pixels[i] = 0xff000000 | p;
        }
        if (!client().publish_cursor(c.arg(0), width, height, data.x, data.y, pixels)) return 0;
    }
    auto& icon = it->second;
    icon.info = {data.type == 3, data.x, data.y, 0, 0, 0};
    icon.width = width;
    icon.height = height;
    icon.alpha = alpha;
    icon.frame = frame;
    if (color) {
        icon.mask.assign(mask->bits.begin(), mask->bits.begin() + count);
        icon.color = std::move(color->bits);
        remove_object(data.color);
    } else icon.mask = std::move(mask->bits);
    remove_object(data.mask);
    return 1;
}

NTSYS(NtUserDestroyCursor) {
    auto guard = lock_gdi();
    auto it = icons.find(c.arg(0));
    if ((c.arg32(1) == 1 || it != icons.end()) && client().destroy_cursor(c.arg(0))) {
        if (it != icons.end()) {
            if (it->second.animation)
                for (auto frame : it->second.animation->frames) icons.erase(frame);
            icons.erase(it);
        }
        return 1;
    }
    *gp<u32>(t_self->teb + teb::LastErrorValue) = 1402;
    return 0;
}

NTSYS(NtUserGetIconSize) {
    auto guard = lock_gdi();
    auto it = icon_step(c.arg(0), c.arg32(1));
    if (it == icons.end() || !it->second.width) return 0;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || !vm.writable(c.arg(3), 4)) return 0;
    *gp<i32>(c.arg(2)) = it->second.width;
    *gp<i32>(c.arg(3)) = it->second.height * 2;
    return 1;
}

NTSYS(NtUserGetIconInfo) {
    auto guard = lock_gdi();
    auto it = icon_step(c.arg(0), 0);
    auto& vm = AddressSpace::get();
    if (it == icons.end() || !vm.writable(c.arg(1), sizeof(IconInfo)) ||
        (c.arg(4) && !vm.writable(c.arg(4), 4))) return 0;
    auto info = it->second.info;
    auto& icon = it->second;
    if (!icon.width) return 0;
    auto clone = [&](const std::vector<u32>& pixels, bool mono) {
        GraphicObject o;
        o.width = icon.width;
        o.height = mono && icon.color.empty() ? 2 * icon.height : icon.height;
        o.monochrome = mono;
        o.bits = pixels;
        return create_graphic(bitmap, std::move(o));
    };
    info.mask = clone(icon.mask, true);
    if (!info.mask) return 0;
    if (!icon.color.empty()) {
        info.color = clone(icon.color, false);
        if (!info.color) { remove_object(info.mask); return 0; }
    }
    std::memcpy(gp<void>(c.arg(1)), &info, sizeof(info));
    if (c.arg(4)) *gp<u32>(c.arg(4)) = icon.color.empty() ? 1 : 32;
    return 1;
}

// RT_ICON stores straight BGRA. Keep it intact for GetIconInfo and DI_IMAGE;
// only the AC_SRC_ALPHA blend consumes premultiplied color channels.
constexpr u32 premultiply_icon(u32 p) {
    u32 alpha = p >> 24;
    if (alpha == 255 || !alpha) return alpha ? p : 0;
    auto channel = [alpha](u8 c) { return (c * alpha + 127) / 255; };
    return (alpha << 24) | (channel(p >> 16) << 16) | (channel(p >> 8) << 8) | channel(p);
}

NTSYS(NtUserDrawIconEx) {
    auto guard = lock_gdi();
    auto it = icon_step(c.arg(3), c.arg32(6));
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
            auto p = icon.color.empty() ? icon.mask[size_t(icon.width) * icon.height + k] : icon.color[k];
            if (flags == 3 && icon.alpha) pixel = source_over(premultiply_icon(p),pixel,0x01ff0000);
            else if (flags == 3) pixel = (pixel & icon.mask[k]) ^ p;
            else pixel = flags == 1 ? icon.mask[k] : p;
        }
    }
    out.damage(b);
    return 1;
}

}  // namespace

bool menu_brush(u32 dc, u64 brush, WindowRect bounds) {
    auto guard = gdi_detail::lock_gdi();
    auto d = gdi_detail::lookup_dc(dc);
    return d && gdi_detail::pattern(*d, {bounds.left, bounds.top, bounds.right, bounds.bottom}, 0xf00021, brush);
}

bool menu_bitmap(u32 dc, u64 bitmap, WindowRect slot, u32 ink) {
    using namespace gdi_detail;
    auto guard = lock_gdi();
    auto d = lookup_dc(dc);
    auto image = lookup_bitmap(bitmap);
    if (!d || !image || (!image->dib && image->bits.empty())) return false;
    int w = std::min(image->width, slot.right - slot.left);
    int h = std::min(image->height, slot.bottom - slot.top);
    if (w <= 0 || h <= 0) return false;
    int x = slot.left + (slot.right - slot.left - w) / 2;
    int y = slot.top + (slot.bottom - slot.top - h) / 2;
    Raster out(*d);
    Box src{0, 0, image->width, image->height};
    auto pixels = image->dib ? image->dib->pixels : image->bits.data();
    auto stride = image->dib ? image->dib->stride : image->width;
    return transfer(out, {x, y, x + w, y + h}, src, src, [&](i64 sx, i64 sy) {
        u32 p = pixels[sy * stride + sx];
        return image->monochrome ? (mono_bit(p) ? white : swap_rb(ink)) : p;
    }, false, image->monochrome ? Transfer::key : Transfer::copy, white, {0xcc, 0xcc});
}
}  // namespace nt
