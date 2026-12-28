#pragma once

#include <algorithm>
#include <cairo/cairo.h>
#include <cairo/cairo-ft.h>
#include "font_catalog.hpp"
#include FT_TRUETYPE_TABLES_H
#include <cmath>
#include "nt.hpp"

namespace nt {
struct LogFont {
    i32 height, width, escapement, orientation, weight;
    u8 italic, underline, strike, charset, precision, clip, quality, pitch;
    char16_t face[32];
};
struct TextMetric {
    i32 height, ascent, descent, internal, external, average, maximum, weight, overhang, xdpi, ydpi;
    char16_t first, last, replacement, space;
    u8 italic, underline, strike, pitch, charset, padding[3];
};
static_assert(sizeof(LogFont) == 92 && sizeof(TextMetric) == 60);

inline LogFont stock_font(u32 id) {
    bool fixed = id == 10 || id == 11 || id == 16;
    LogFont f{};
    f.height = id == 17 ? -12 : -14;
    f.weight = id == 13 ? 700 : 400;
    f.charset = id == 10 ? 255 : 0;
    f.pitch = fixed ? 0x31 : 0x22;
    std::char_traits<char16_t>::copy(f.face, fixed ? u"Courier New" : u"Segoe UI", fixed ? 11 : 8);
    return f;
}

// Both measurement and drawing realize the same logical font on a Cairo image DC.
inline TextMetric realize_font(cairo_t* cr, const LogFont& f) {
    auto face = upcase(std::u16string(f.face));
    bool fixed = (f.pitch & 3) == 1 || face == u"COURIER NEW" || face == u"CONSOLAS";
    if (auto ft = font_face(f.face, f.weight, f.italic)) {
        auto font = cairo_ft_font_face_create_for_ft_face(ft, 0);
        cairo_set_font_face(cr, font);
        cairo_font_face_destroy(font);
        fixed = FT_IS_FIXED_WIDTH(ft);
    } else {
        // Minimal console roots have no Windows font files.
        auto family = fixed ? "monospace" : "sans-serif";
        cairo_select_font_face(cr, family, f.italic ? CAIRO_FONT_SLANT_ITALIC : CAIRO_FONT_SLANT_NORMAL,
                               f.weight >= 600 ? CAIRO_FONT_WEIGHT_BOLD : CAIRO_FONT_WEIGHT_NORMAL);
    }
    double size = f.height ? std::clamp(std::abs(double(f.height)), 1., 1024.) : 14.;
    cairo_font_extents_t e{};
    if (f.height > 0) { // Positive heights specify the cell, negative heights specify the em.
        cairo_set_font_size(cr, 100);
        cairo_font_extents(cr, &e);
        size *= 100 / std::max(1., e.ascent + e.descent);
    }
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
    TextMetric m{};
    m.ascent = std::ceil(e.ascent);
    m.descent = std::ceil(e.descent);
    m.height = m.ascent + m.descent;
    m.internal = std::max(0, m.height - int(std::round(size)));
    m.external = std::max(0, int(std::ceil(e.height)) - m.height);
    m.average = std::max(1, int(std::round(a.x_advance)));
    m.maximum = std::max(m.average, int(std::ceil(e.max_x_advance)));
    m.weight = f.weight ? f.weight : 400;
    m.xdpi = m.ydpi = 96;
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
    explicit FontMeasure(const LogFont& f) {
        auto surface = cairo_image_surface_create(CAIRO_FORMAT_RGB24, 1, 1);
        cr = cairo_create(surface);
        cairo_surface_destroy(surface);
        metric = realize_font(cr, f);
    }
    ~FontMeasure() { cairo_destroy(cr); }
    FontMeasure(const FontMeasure&) = delete;
    FontMeasure& operator=(const FontMeasure&) = delete;
};

// Keep explicit UTF-16 counts (including embedded NULs) and return cumulative
// advances per code unit for GetTextExtentExPointW. Cairo's toy API has no shaping.
inline int text_run(cairo_t* cr, const LogFont& f, const char16_t* text, u32 count, i32* advances = nullptr,
                    i32* fit = nullptr, i32 limit = 0, bool draw = false, double x = 0, double y = 0,
                    bool indexed = false, const i32* spacing = nullptr, bool paired = false) {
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
            u32 glyph = indexed ? ch : FT_Get_Char_Index(primary, ch);
            auto fallback = !indexed && !glyph ? font_face(f.face, f.weight, f.italic, ch) : nullptr;
            if (fallback) {
                cairo_save(cr);
                auto face = cairo_ft_font_face_create_for_ft_face(fallback, 0);
                cairo_set_font_face(cr, face);
                cairo_font_face_destroy(face);
                glyph = FT_Get_Char_Index(fallback, ch);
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
}  // namespace nt
