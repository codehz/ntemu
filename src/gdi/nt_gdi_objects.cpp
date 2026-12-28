#include "gdi_internal.hpp"
#include <cmath>

namespace nt {
namespace gdi_detail {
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
namespace {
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
}  // namespace
}  // namespace gdi_detail
}  // namespace nt
