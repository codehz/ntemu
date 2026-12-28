#pragma once
// Included with the GDI object table locked by each entry point.
FT_Face glyph_face(Call& c) {
    auto f = selected_font(lookup_dc(c.arg(0)));
    if (!f) return nullptr;
    auto face = font_face(f->face, f->weight, f->italic);
    if (!face) return nullptr;
    double size = f->height ? std::abs(double(f->height)) : 14;
    if (f->height > 0 && face->ascender > face->descender)
        size *= double(face->units_per_EM) / (face->ascender - face->descender);
    return FT_Set_Pixel_Sizes(face, 0, std::clamp(std::round(size), 1., 1024.)) ? nullptr : face;
}

NTSYS(NtGdiGetFontData) {
    std::lock_guard guard(lock);
    auto face = glyph_face(c);
    auto tag = __builtin_bswap32(c.arg32(1));
    FT_ULong len = 0;
    if (!face || FT_Load_Sfnt_Table(face, tag, 0, nullptr, &len) || c.arg32(2) > len) return invalid;
    len -= c.arg32(2);
    if (!c.arg(3) || !c.arg32(4)) return len;
    len = std::min<FT_ULong>(len, c.arg32(4));
    if (!len) return 0;
    if (!AddressSpace::get().writable(c.arg(3), len) ||
        FT_Load_Sfnt_Table(face, tag, c.arg32(2), gp<u8>(c.arg(3)), &len)) return invalid;
    return len;
}

NTSYS(NtGdiGetGlyphIndicesW) {
    auto& vm = AddressSpace::get();
    u32 n = c.arg32(2);
    if (!n) return 0;
    if (n > 65535 || !vm.readable(c.arg(1), n * 2) || !vm.writable(c.arg(3), n * 2)) return invalid;
    std::lock_guard guard(lock);
    auto face = glyph_face(c);
    if (!face) return invalid;
    for (u32 i = 0; i < n; ++i) {
        auto id = font_glyph(face, gp<u16>(c.arg(1))[i]);
        gp<u16>(c.arg(3))[i] = !id && (c.arg32(4) & 1) ? 0xffff : id;
    }
    return n;
}

bool char_widths(Call& c, bool abc) {
    auto& vm = AddressSpace::get();
    u32 n = c.arg32(2), flags = c.arg32(4);
    if (!n || n > 65536 || (c.arg(3) && !vm.readable(c.arg(3), n * 2)) ||
        !vm.writable(c.arg(5), n * (abc ? 12 : 4))) return false;
    std::lock_guard guard(lock);
    auto face = glyph_face(c);
    if (!face) return false;
    bool integer = flags & (abc ? 1 : 2), indexed = flags & (abc ? 2 : 8);
    auto dest = c.arg(5);
    auto emit = [&](FT_Pos v) {
        if (integer) *gp<i32>(dest) = (v + 32) >> 6;
        else *gp<float>(dest) = v / 64.f;
        dest += 4;
    };
    for (u32 i = 0; i < n; ++i) {
        u32 ch = c.arg(3) ? gp<u16>(c.arg(3))[i] : c.arg32(1) + i;
        auto id = indexed ? ch : font_glyph(face, ch);
        // Uniscribe caches indexed ABCs as floats but lays out device glyphs.
        // Use the same hinted advances as GetCharABCWidthsI and text output.
        if (FT_Load_Glyph(face, id, integer || indexed ? FT_LOAD_DEFAULT : FT_LOAD_NO_HINTING)) return false;
        auto& m = face->glyph->metrics;
        if (abc) {
            emit(m.horiBearingX);
            emit(m.width);
            emit(m.horiAdvance - m.horiBearingX - m.width);
        } else emit(m.horiAdvance);
    }
    return true;
}
NTSYS(NtGdiGetCharWidthW) { return char_widths(c, false); }
NTSYS(NtGdiGetCharABCWidthsW) { return char_widths(c, true); }

NTSYS(NtGdiGetGlyphOutline) {
    auto& vm = AddressSpace::get();
    u32 flags = c.arg32(2), format = flags & ~0x180u;
    if (!vm.writable(c.arg(3), 20) || !vm.readable(c.arg(6), 16) ||
        (format > 1 && (format < 4 || format > 6))) return invalid;
    auto mat = gp<i32>(c.arg(6));
    FT_Matrix transform{mat[0], mat[2], mat[1], mat[3]};
    std::lock_guard guard(lock);
    auto face = glyph_face(c);
    if (!face) return invalid;
    u32 id = flags & 0x80 ? c.arg32(1) : font_glyph(face, c.arg32(1));
    FT_Set_Transform(face, &transform, nullptr);
    auto error = FT_Load_Glyph(face, id, FT_LOAD_NO_BITMAP | ((flags & 0x100) ? FT_LOAD_NO_HINTING : 0));
    FT_Set_Transform(face, nullptr, nullptr);
    auto g = face->glyph;
    if (error || FT_Render_Glyph(g, format == 1 ? FT_RENDER_MODE_MONO : FT_RENDER_MODE_NORMAL)) return invalid;
    const auto& b = g->bitmap;
    auto gm = gp<i32>(c.arg(3));
    gm[0] = b.width;
    gm[1] = b.rows;
    gm[2] = g->bitmap_left;
    gm[3] = g->bitmap_top;
    gm[4] = u16((g->advance.x + 32) >> 6) | (u32(u16((-g->advance.y + 32) >> 6)) << 16);
    if (!format) return 0;
    u32 bytes = format == 1 ? (b.width + 7) / 8 : b.width;
    u32 stride = (bytes + 3) & ~3u;
    u64 size = u64(stride) * b.rows;
    if (!c.arg(5) || !c.arg32(4) || !size) return size;
    if (size > c.arg32(4) || !vm.writable(c.arg(5), size)) return invalid;
    for (u32 y = 0; y < b.rows; ++y) {
        auto src = b.buffer + i64(y) * b.pitch;
        auto dest = gp<u8>(c.arg(5)) + y * stride;
        if (format == 1) std::memcpy(dest, src, bytes);
        else for (u32 x = 0; x < bytes; ++x) dest[x] = ((src[x] << (2 * format - 6)) + 127) / 255;
        std::memset(dest + bytes, 0, stride - bytes);
    }
    return size;
}
