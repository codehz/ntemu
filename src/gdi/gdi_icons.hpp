// Included in nt_gdi.cpp. USER32 decodes PE resources and transfers ownership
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
        std::lock_guard guard(lock);
        icons.emplace(handle, Icon{});
    }
    return handle;
}

NTSYS(NtUserSetCursorIconDataEx) {
    if (!AddressSpace::get().readable(c.arg(3), sizeof(CursorData))) return 0;
    CursorData data;
    std::memcpy(&data, gp<void>(c.arg(3)), sizeof(data));
    std::lock_guard guard(lock);
    auto it = icons.find(c.arg(0));
    auto mask = find(data.mask, bitmap), color = find(data.color, bitmap);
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
    std::lock_guard guard(lock);
    auto it = icons.find(c.arg(0));
    if ((c.arg32(1) == 1 || it != icons.end()) && client().destroy_cursor(c.arg(0))) {
        if (it != icons.end()) icons.erase(it);
        return 1;
    }
    *gp<u32>(t_self->teb + 0x68) = 1402;
    return 0;
}

NTSYS(NtUserGetIconSize) {
    std::lock_guard guard(lock);
    auto it = icons.find(c.arg(0));
    if (it == icons.end() || !it->second.width) return 0;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || !vm.writable(c.arg(3), 4)) return 0;
    *gp<i32>(c.arg(2)) = it->second.width;
    *gp<i32>(c.arg(3)) = it->second.height * 2;
    return 1;
}

NTSYS(NtUserGetIconInfo) {
    std::lock_guard guard(lock);
    auto it = icons.find(c.arg(0));
    auto& vm = AddressSpace::get();
    if (it == icons.end() || !vm.writable(c.arg(1), sizeof(IconInfo)) ||
        (c.arg(4) && !vm.writable(c.arg(4), 4))) return 0;
    auto info = it->second.info;
    auto& icon = it->second;
    if (!icon.width) return 0;
    auto clone = [&](const std::vector<u32>& pixels, bool mono) {
        GdiObject o;
        o.width = icon.width;
        o.height = icon.height;
        o.monochrome = mono;
        o.bits = pixels;
        return create(bitmap, std::move(o));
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
    std::lock_guard guard(lock);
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
