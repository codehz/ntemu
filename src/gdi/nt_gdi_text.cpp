#include <cairo/cairo-ft.h>
#include <string>
#include <string_view>
#include "font_catalog.hpp"
#include "gdi_font.hpp"
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "menu_gdi.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "log.hpp"

#include FT_TRUETYPE_TABLES_H
#include <cmath>

namespace nt {
namespace {
using namespace gdi_detail;

// Keep Cairo output and device glyph metrics on the same grid.
constexpr FT_Int32 device_hint = FT_LOAD_FORCE_AUTOHINT;

// Both measurement and drawing realize the same logical font on a Cairo image DC.
TextMetric realize_font(cairo_t* cr, const LogFont& f, u32 dpi) {
    auto face = upcase(std::u16string(f.face));
    bool fixed = (f.pitch & 3) == 1 || face == u"COURIER NEW" || face == u"CONSOLAS";
    TextMetric m{};
    int em, x_em;
    auto ft = sized_font_face(f, dpi, em, x_em, &m);
    if (ft) {
        auto font = cairo_ft_font_face_create_for_ft_face(ft, device_hint);
        cairo_set_font_face(cr, font);
        cairo_font_face_destroy(font);
        fixed = FT_IS_FIXED_WIDTH(ft);
    } else {
        // Minimal console roots have no Windows font files.
        auto family = fixed ? "monospace" : "sans-serif";
        cairo_select_font_face(cr, family, f.italic ? CAIRO_FONT_SLANT_ITALIC : CAIRO_FONT_SLANT_NORMAL,
                               f.weight >= 600 ? CAIRO_FONT_WEIGHT_BOLD : CAIRO_FONT_WEIGHT_NORMAL);
    }
    double size = em;
    cairo_font_extents_t e{};
    if (!ft && f.height > 0) {
        cairo_set_font_size(cr, 100);
        cairo_font_extents(cr, &e);
        size *= 100 / std::max(1., e.ascent + e.descent);
    }
    if (ft) {
        cairo_matrix_t matrix;
        cairo_matrix_init_scale(&matrix, x_em, em);
        cairo_set_font_matrix(cr, &matrix);
    } else {
        cairo_set_font_size(cr, size);
        cairo_text_extents_t a{};
        cairo_text_extents(cr, "x", &a);
        if (f.width && a.x_advance > 0) {
            cairo_matrix_t matrix;
            cairo_matrix_init_scale(&matrix, size * std::min(1024., std::abs(double(f.width))) / a.x_advance, size);
            cairo_set_font_matrix(cr, &matrix);
            cairo_text_extents(cr, "x", &a);
        }
        cairo_font_extents(cr, &e);
        m.average = std::max(1, int(std::round(a.x_advance)));
        m.maximum = std::max(m.average, int(std::ceil(e.max_x_advance)));
    }
    if (f.height == font_px(system_font.height, dpi) && f.width == font_px(system_font.width, dpi) &&
        f.weight == system_font.weight && face == u"SYSTEM" && !f.italic && !f.underline && !f.strike)
        return scaled_system_metric(dpi);
    if (!ft) {
        m.ascent = std::ceil(e.ascent);
        m.descent = std::ceil(e.descent);
        m.height = m.ascent + m.descent;
        m.internal = std::max(0, m.height - int(std::round(size)));
        m.external = std::max(0, int(std::ceil(e.height)) - m.height);
    }
    m.weight = f.weight ? f.weight : 400;
    m.xdpi = m.ydpi = dpi;
    m.space = m.first = u' ';
    m.last = 0xfffd;
    m.replacement = u'?';
    m.italic = f.italic;
    m.underline = f.underline;
    m.strike = f.strike;
    m.pitch = (f.pitch & 0xf0) | (fixed ? 6 : 7);
    m.charset = f.charset == 1 ? 0 : f.charset;
    return m;
}

struct FontMeasure {
    cairo_t* cr;
    TextMetric metric;
    FontMeasure(const LogFont& f, u32 dpi) {
        auto surface = cairo_image_surface_create(CAIRO_FORMAT_RGB24, 1, 1);
        cr = cairo_create(surface);
        cairo_surface_destroy(surface);
        metric = realize_font(cr, f, dpi);
    }
    ~FontMeasure() { cairo_destroy(cr); }
    FontMeasure(const FontMeasure&) = delete;
    FontMeasure& operator=(const FontMeasure&) = delete;
};

// Keep explicit UTF-16 counts (including embedded NULs) and return cumulative
// advances per code unit for GetTextExtentExPointW. Cairo's toy API has no shaping.
int text_run(cairo_t* cr, const LogFont& f, const char16_t* text, u32 count, i32* advances = nullptr,
                    i32* fit = nullptr, i32 limit = 0, bool draw = false, double x = 0, double y = 0,
                    bool indexed = false, const i32* spacing = nullptr, bool paired = false,
                    int underline = -1) {
    auto primary = font_face(f.face, f.weight, f.italic);
    double width = 0;
    if (fit) *fit = 0;
    for (u32 i = 0; i < count;) {
        u32 start = i, ch = text[i++];
        if (!indexed && ch >= 0xd800 && ch <= 0xdbff && i < count && text[i] >= 0xdc00 && text[i] <= 0xdfff)
            ch = 0x10000 + (ch - 0xd800) * 1024 + text[i++] - 0xdc00;
        else if (!indexed && ch >= 0xd800 && ch <= 0xdfff) ch = 0xfffd;
        cairo_text_extents_t ext{};
        if (indexed || primary) {
            u32 glyph = indexed ? ch : font_glyph(primary, ch);
            auto fallback = !indexed && !glyph ? font_face(f.face, f.weight, f.italic, ch) : nullptr;
            if (fallback) {
                glyph = font_glyph(fallback, ch);
                cairo_save(cr);
                auto face = cairo_ft_font_face_create_for_ft_face(fallback, device_hint);
                cairo_set_font_face(cr, face);
                cairo_font_face_destroy(face);
            }
            cairo_glyph_t g{glyph, x + width, y};
            cairo_glyph_extents(cr, &g, 1, &ext);
            if (draw) cairo_show_glyphs(cr, &g, 1);
            if (fallback) cairo_restore(cr);
        } else {
            char utf8[5]{};
            int n = ch < 128 ? 1 : ch < 2048 ? 2 : ch < 65536 ? 3 : 4;
            for (int j = n - 1; j; --j, ch >>= 6) utf8[j] = 0x80 | (ch & 63);
            utf8[0] = ch | (n == 1 ? 0 : n == 2 ? 0xc0 : n == 3 ? 0xe0 : 0xf0);
            cairo_text_extents(cr, utf8, &ext);
            if (draw) {
                cairo_move_to(cr, x + width, y);
                cairo_show_text(cr, utf8);
            }
        }
        if (draw && u32(underline) >= start && u32(underline) < i) {
            cairo_rectangle(cr, x + width, y + 1, ext.x_advance, 1);
            cairo_fill(cr);
        }
        if (spacing) {
            for (u32 j = start; j < i; ++j) {
                width += *spacing++;
                if (paired) y += *spacing++;
            }
        } else width += ext.x_advance;
        int end = std::lround(width);
        if (advances) std::fill(advances + start, advances + i, end);
        if (fit && end <= limit) *fit = i;
    }
    return std::lround(width);
}

const LogFont* selected_font(DC* d) {
    return d ? lookup_font(d->attr->font, d->dpi) : nullptr;
}

FT_Face glyph_face(Call& c) {
    auto d = lookup_dc(c.arg(0));
    auto f = selected_font(d);
    if (!f) return nullptr;
    int em, x_em;
    auto face = sized_font_face(*f, d->dpi, em, x_em);
    return face && !FT_Set_Pixel_Sizes(face, x_em, em) ? face : nullptr;
}

NTSYS(NtGdiGetFontData) {
    auto guard = lock_gdi();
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
    auto guard = lock_gdi();
    auto face = glyph_face(c);
    if (!face) return invalid;
    for (u32 i = 0; i < n; ++i) {
        auto id = font_glyph(face, gp<u16>(c.arg(1))[i]);
        gp<u16>(c.arg(3))[i] = !id && (c.arg32(4) & 1) ? 0xffff : id;
    }
    return n;
}

NTSYS(NtGdiGetCharWidthInfo) {
    CharWidthInfo widths;
    if (!AddressSpace::get().writable(c.arg(1), sizeof(widths))) return 0;
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto f = selected_font(d);
    int em, x_em;
    if (!f || !sized_font_face(*f, d->dpi, em, x_em, nullptr, &widths)) return 0;
    memcpy(gp<void>(c.arg(1)), &widths, sizeof(widths));
    return 1;
}

bool char_widths(Call& c, bool abc) {
    auto& vm = AddressSpace::get();
    u32 n = c.arg32(2), flags = c.arg32(4);
    if (!n || n > 65536 || (c.arg(3) && !vm.readable(c.arg(3), n * 2)) ||
        !vm.writable(c.arg(5), n * (abc ? 12 : 4))) return false;
    auto guard = lock_gdi();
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
        if (FT_Load_Glyph(face, id, integer || indexed ? device_hint : FT_LOAD_NO_HINTING)) return false;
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
    auto guard = lock_gdi();
    auto face = glyph_face(c);
    if (!face) return invalid;
    u32 id = flags & 0x80 ? c.arg32(1) : font_glyph(face, c.arg32(1));
    FT_Set_Transform(face, &transform, nullptr);
    auto hint = flags & 0x100 ? FT_LOAD_NO_HINTING : device_hint;
    auto error = FT_Load_Glyph(face, id, FT_LOAD_NO_BITMAP | hint);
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
    auto guard = lock_gdi();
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
    auto guard = lock_gdi();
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
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto f = selected_font(d);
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
    FontMeasure measure(*f, d->dpi);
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
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto f = selected_font(d);
    if (!f) return 0;
    FontMeasure measure(*f, d->dpi);
    if (cairo_status(measure.cr) != CAIRO_STATUS_SUCCESS) return 0;
    auto out = gp<u8>(c.arg(1));
    memcpy(out, &measure.metric, sizeof(TextMetric));
    memset(out + sizeof(TextMetric), 0, size - sizeof(TextMetric));
    return 1;
}

NTSYS(NtGdiGetTextFaceW) {
    auto guard = lock_gdi();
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
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    auto f = selected_font(d);
    if (!f) return false;
    FontMeasure measure(*f, d->dpi);
    if (d && d->submit == DC::Submit::MenuOwner)
        LOG_TRACE("[menu] height=%d ascent=%d descent=%d", measure.metric.height,
                  measure.metric.ascent, measure.metric.descent);
    int width = text_run(measure.cr, *f, gp<char16_t>(c.arg(1)), count, gp<i32>(dx), gp<i32>(fit),
                         c.arg32(3), false, 0, 0, c.arg32(extended ? 7 : 4) & 2);
    if (cairo_status(measure.cr) != CAIRO_STATUS_SUCCESS) return false;
    gp<i32>(dest)[0] = width;
    gp<i32>(dest)[1] = count ? measure.metric.height : 0;
    return true;
}
NTSYS(NtGdiGetTextExtent) { return text_extent(c, false); }
NTSYS(NtGdiGetTextExtentExW) { return text_extent(c, true); }

NTSYS(NtGdiExtTextOutW) {
    auto guard = lock_gdi();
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
        // Shape antialiasing does not affect Cairo's font options. A 1-bpp
        // DrawState mask cannot represent partially covered glyph pixels.
        if (auto image = d->target ? nullptr : lookup_bitmap(d->image); image && image->monochrome) {
            auto options = cairo_font_options_create();
            cairo_get_font_options(cr, options);
            cairo_font_options_set_antialias(options, CAIRO_ANTIALIAS_NONE);
            cairo_set_font_options(cr, options);
            cairo_font_options_destroy(options);
        }
        auto text = gp<char16_t>(c.arg(5));
        double x = i32(c.arg32(1)), y = i32(c.arg32(2));
        auto font = realize_font(cr, *f, d->dpi);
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

MenuExtent menu_text_extent(std::u16string_view text) {
    if (text.empty()) return {};
    auto guard = lock_gdi();
    constexpr auto font = menu_font(96);
    FontMeasure measure(font, 96);
    return {text_run(measure.cr, font, text.data(), text.size()), measure.metric.height};
}

int menu_text_height(u32 dpi) {
    auto guard = lock_gdi();
    TextMetric metric{};
    int em, x_em;
    auto font = menu_font(dpi);
    if (sized_font_face(font, dpi, em, x_em, &metric)) return metric.height;
    return FontMeasure(font, dpi).metric.height;
}

void menu_text_draw(cairo_t* cr, std::u16string_view text, int x, int y, u32 color, int underline, u32 dpi) {
    if (text.empty()) return;
    auto guard = lock_gdi();
    auto font = menu_font(dpi);
    cairo_save(cr);
    // The current path is not part of Cairo's saved graphics state.
    auto path = cairo_has_current_point(cr) ? cairo_copy_path(cr) : nullptr;
    cairo_new_path(cr);
    auto metric = realize_font(cr, font, dpi);
    color_source(cr, color);
    text_run(cr, font, text.data(), text.size(), nullptr, nullptr, 0, true, x, double(y) + metric.ascent,
             false, nullptr, false, underline);
    cairo_new_path(cr);
    if (path) {
        cairo_append_path(cr, path);
        cairo_path_destroy(path);
    }
    cairo_restore(cr);
}
}  // namespace nt
