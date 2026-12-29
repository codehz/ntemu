#include <map>
#include <tuple>
#include <cstring>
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

#include <cmath>

namespace nt {
namespace {
using namespace gdi_detail;

const RealizedFont* selected(DC* dc) {
    auto f = dc ? lookup_font(dc->attr->font, dc->dpi) : nullptr;
    return f ? realize_font(*f, dc->dpi) : nullptr;
}

using GlyphKey = std::tuple<u32, int, int, bool, bool, bool, bool, u32>;
std::map<GlyphKey, FontGlyph> glyph_cache;

// Submit the misses from one batch together. Indexed requests never pass
// through cmap or font fallback, including Uniscribe's floating-point ABCs.
bool glyphs(const RealizedFont& f, const u32* codes, u32 n, FontGlyph* out, bool indexed,
            bool fallback = false, bool unhinted = false) {
    auto& cache = glyph_cache;
    auto key = [&](u32 code) { return GlyphKey{f.face.id, f.em, f.x_em, f.natural, indexed, fallback, unhinted, code}; };
    auto p = font_mailbox();
    if (!p) return false;
    u32 missing[FontBatch], count = 0;
    for (u32 i = 0; i < n; ++i) {
        if (auto it = cache.find(key(codes[i])); it != cache.end()) out[i] = it->second;
        else {
            missing[count] = i;
            p->codes[count++] = codes[i];
        }
    }
    if (!count) return true;
    p->face = f.face.id;
    p->em = f.em;
    p->x_em = f.x_em;
    p->natural = f.natural;
    p->indexed = indexed;
    p->fallback = fallback;
    p->unhinted = unhinted;
    p->count = count;
    if (!font_request(FontGlyphs)) return false;
    if (cache.size() + count > 16384) cache.clear();
    for (u32 i = 0; i < count; ++i) {
        auto& g = out[missing[i]] = p->glyphs[i];
        // Recover integral GDI pixels after DWrite's design-unit conversion.
        if (!unhinted) {
            g.advance = std::round(g.advance);
            g.left = std::round(g.left);
            g.right = std::round(g.right);
        }
        cache.emplace(key(codes[missing[i]]), g);
    }
    return true;
}

struct Mask {
    std::unique_ptr<cairo_surface_t, decltype(&cairo_surface_destroy)> image{nullptr, cairo_surface_destroy};
    int left, top, dx, dy;
};
using MaskKey = std::tuple<u32, u32, int, int, bool, bool, bool, i32, i32, i32, i32>;
std::map<MaskKey, Mask> mask_cache;
size_t mask_bytes;

const Mask* bitmap(const RealizedFont& f, const FontGlyph& g, bool mono,
                   bool unhinted = false, const i32* mat = nullptr) {
    auto& cache = mask_cache;
    auto& bytes = mask_bytes;
    static constexpr i32 identity[] = {65536, 0, 0, 65536};
    if (!mat) mat = identity;
    MaskKey key{g.face, g.glyph, f.em, f.x_em, f.natural, mono, unhinted, mat[0], mat[1], mat[2], mat[3]};
    if (auto it = cache.find(key); it != cache.end()) return &it->second;
    auto p = font_mailbox();
    if (!p) return nullptr;
    p->face = g.face;
    p->glyph = g.glyph;
    p->em = f.em;
    p->x_em = f.x_em;
    p->natural = f.natural;
    p->mono = mono;
    p->unhinted = unhinted;
    p->xx = mat[0] / 65536.f;
    p->xy = mat[2] / 65536.f;
    p->yx = mat[1] / 65536.f;
    p->yy = mat[3] / 65536.f;
    if (!font_request(FontBitmap)) return nullptr;
    int w = p->width, h = p->rows;
    if (w < 0 || h < 0 || i64(w) * h > FontBytes) return nullptr;
    Mask mask;
    mask.image.reset(cairo_image_surface_create(CAIRO_FORMAT_A8, w, h));
    auto image = mask.image.get();
    if (cairo_surface_status(image) != CAIRO_STATUS_SUCCESS) return nullptr;
    int stride = cairo_image_surface_get_stride(image);
    auto data = cairo_image_surface_get_data(image);
    for (int y = 0; y < h && w; ++y) memcpy(data + y * stride, p->data + y * w, w);
    cairo_surface_mark_dirty(image);
    mask.left = p->left;
    mask.top = p->top;
    mask.dx = p->dx;
    mask.dy = p->dy;
    if (cache.size() >= 4096 || bytes + stride * h > 16 * 1024 * 1024) {
        cache.clear();
        bytes = 0;
    }
    bytes += stride * h;
    return &cache.emplace(key, std::move(mask)).first->second;
}

// UTF-16 counts, cumulative extents and explicit advances belong to GDI,
// not to a second shaping pass over glyphs already laid out by Uniscribe.
bool text_run(const RealizedFont& f, const char16_t* text, u32 count, int& extent,
              bool indexed = false, const i32* spacing = nullptr, bool paired = false,
              cairo_t* cr = nullptr, double x = 0, double y = 0, bool mono = false, int underline = -1,
              i32* advances = nullptr, i32* fit = nullptr, i32 limit = 0) {
    double width = 0;
    if (fit) *fit = 0;
    for (u32 i = 0; i < count;) {
        u32 codes[FontBatch], end[FontBatch], n = 0, start = i;
        FontGlyph batch[FontBatch];
        while (i < count && n < FontBatch) {
            u32 ch = text[i++];
            if (!indexed && ch >= 0xd800 && ch <= 0xdbff && i < count && text[i] >= 0xdc00 && text[i] <= 0xdfff)
                ch = 0x10000 + (ch - 0xd800) * 1024 + text[i++] - 0xdc00;
            else if (!indexed && ch >= 0xd800 && ch <= 0xdfff) ch = 0xfffd;
            codes[n] = ch;
            end[n++] = i;
        }
        if (!glyphs(f, codes, n, batch, indexed, !indexed)) return false;
        for (u32 j = 0; j < n; start = end[j++]) {
            auto& g = batch[j];
            if (cr) {
                auto mask = bitmap(f, g, mono || f.mono);
                if (!mask) return false;
                if (cairo_image_surface_get_width(mask->image.get()))
                    cairo_mask_surface(cr, mask->image.get(), x + width + mask->left, y - mask->top);
                if (u32(underline) >= start && u32(underline) < end[j]) {
                    cairo_rectangle(cr, x + width, y + 1, g.advance, 1);
                    cairo_fill(cr);
                }
            }
            if (spacing) {
                for (u32 k = start; k < end[j]; ++k) {
                    width += *spacing++;
                    if (paired) y += *spacing++;
                }
            } else width += g.advance;
            if (advances) std::fill(advances + start, advances + end[j], std::lround(width));
            if (fit && width <= limit) *fit = end[j];
        }
    }
    extent = std::lround(width);
    return true;
}

NTSYS(NtGdiGetFontData) {
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    auto p = font_mailbox();
    if (!f || !p) return invalid;
    p->face = f->face.id;
    p->tag = c.arg32(1);
    p->offset = c.arg32(2);
    p->capacity = c.arg(3) ? c.arg32(4) : 0;
    if (!font_request(FontData)) return invalid;
    if (!p->capacity) return p->remaining;
    u32 size = std::min(p->remaining, p->capacity);
    if (!size) return 0;
    if (!AddressSpace::get().writable(c.arg(3), size)) return invalid;
    for (u32 done = 0; ; ) {
        u32 n = p->bytes;
        if (!n || n > FontBytes || n > size - done) return invalid;
        memcpy(gp<u8>(c.arg(3)) + done, p->data, n);
        done += n;
        if (done == size) return done;
        p->offset += n;
        p->capacity -= n;
        if (!font_request(FontData)) return invalid;
    }
}

NTSYS(NtGdiGetGlyphIndicesW) {
    auto& vm = AddressSpace::get();
    u32 n = c.arg32(2);
    if (!n) return 0;
    if (n > 65535 || !vm.readable(c.arg(1), n * 2) || !vm.writable(c.arg(3), n * 2)) return invalid;
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    if (!f) return invalid;
    for (u32 i = 0; i < n; i += FontBatch) {
        u32 codes[FontBatch], count = std::min<u32>(n - i, FontBatch);
        FontGlyph batch[FontBatch];
        std::copy_n(gp<u16>(c.arg(1)) + i, count, codes);
        if (!glyphs(*f, codes, count, batch, false)) return invalid;
        for (u32 j = 0; j < count; ++j) {
            auto id = batch[j].glyph;
            gp<u16>(c.arg(3))[i+j] = !id && (c.arg32(4) & 1) ? 0xffff : id;
        }
    }
    return n;
}

NTSYS(NtGdiGetCharWidthInfo) {
    i32 widths[3];
    if (!AddressSpace::get().writable(c.arg(1), sizeof(widths))) return 0;
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    if (!f || !f->face.min_d) return 0;
    widths[0] = f->horizontal(f->face.min_a);
    widths[1] = f->horizontal(f->face.min_c);
    widths[2] = std::max(1, f->horizontal(f->face.min_d));
    memcpy(gp<void>(c.arg(1)), &widths, sizeof(widths));
    return 1;
}

bool char_widths(Call& c, bool abc) {
    auto& vm = AddressSpace::get();
    u32 n = c.arg32(2), flags = c.arg32(4);
    if (!n || n > 65536 || (c.arg(3) && !vm.readable(c.arg(3), n * 2)) ||
        !vm.writable(c.arg(5), n * (abc ? 12 : 4))) return false;
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    if (!f) return false;
    bool integer = flags & (abc ? 1 : 2), indexed = flags & (abc ? 2 : 8);
    auto dest = c.arg(5);
    auto emit = [&](float v) {
        if (integer) *gp<i32>(dest) = std::lround(v);
        else *gp<float>(dest) = v;
        dest += 4;
    };
    for (u32 i = 0; i < n; i += FontBatch) {
        u32 codes[FontBatch], count = std::min<u32>(n - i, FontBatch);
        FontGlyph batch[FontBatch];
        for (u32 j = 0; j < count; ++j)
            codes[j] = c.arg(3) ? gp<u16>(c.arg(3))[i+j] : c.arg32(1) + i + j;
        if (!glyphs(*f, codes, count, batch, indexed, false, !integer && !indexed)) return false;
        for (u32 j = 0; j < count; ++j) {
            auto& g = batch[j];
            if (abc) {
                emit(g.left);
                emit(g.advance - g.left - g.right);
                emit(g.right);
            } else emit(g.advance);
        }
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
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    u32 ch = c.arg32(1);
    FontGlyph g;
    if (!f || !glyphs(*f, &ch, 1, &g, flags & 0x80)) return invalid;
    auto mask = bitmap(*f, g, format == 1, flags & 0x100, mat);
    if (!mask) return invalid;
    auto image = mask->image.get();
    u32 width = cairo_image_surface_get_width(image), rows = cairo_image_surface_get_height(image);
    auto gm = gp<i32>(c.arg(3));
    gm[0] = width;
    gm[1] = rows;
    gm[2] = mask->left;
    gm[3] = mask->top;
    gm[4] = u16(mask->dx) | (u32(u16(mask->dy)) << 16);
    if (!format) return 0;
    u32 bytes = format == 1 ? (width + 7) / 8 : width;
    u32 stride = (bytes + 3) & ~3u;
    u64 size = u64(stride) * rows;
    if (!c.arg(5) || !c.arg32(4) || !size) return size;
    if (size > c.arg32(4) || !vm.writable(c.arg(5), size)) return invalid;
    cairo_surface_flush(image);
    for (u32 y = 0; y < rows; ++y) {
        auto src = cairo_image_surface_get_data(image) + y * cairo_image_surface_get_stride(image);
        auto dest = gp<u8>(c.arg(5)) + y * stride;
        std::memset(dest, 0, stride);
        if (format == 1) {
            for (u32 x = 0; x < width; ++x) if (src[x]) dest[x/8] |= 0x80 >> (x % 8);
        } else for (u32 x = 0; x < width; ++x) dest[x] = ((src[x] << (2 * format - 6)) + 127) / 255;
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
    auto f = selected(d);
    if (!f) return 0;
    // Uniscribe caches glyph indices per realization, not per DC.
    auto id = u32(d->attr->font);
    Realization info{size, 3, id, id, 1, u16(f->face.index), u16(f->face.simulations)};
    memcpy(gp<void>(c.arg(1)), &info, std::min<size_t>(size, sizeof(info)));
    if (size > sizeof(info)) memset(gp<u8>(c.arg(1)) + sizeof(info), 0, size - sizeof(info));
    return 1;
}

NTSYS(NtGdiFontIsLinked) {
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    u32 code = 0x4e00;
    FontGlyph g;
    return f && glyphs(*f, &code, 1, &g, false, true) && g.face != f->face.id;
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
    auto f = selected(d);
    if (!f) return 0;
    auto& face = f->face;
    std::u16string_view name = face.family, style = face.style;
    OutlineMetric m{};
    m.family = m.face = m.full = sizeof(m);
    m.style = m.family + (name.size() + 1) * 2;
    m.size = m.style + (style.size() + 1) * 2;
    if (!c.arg(2)) return m.size;
    u32 size = std::min(c.arg32(1), m.size);
    if (!size || !AddressSpace::get().writable(c.arg(2), size)) return 0;
    m.text = f->metric;
    auto px = [&](int v) -> i32 { return std::lround(double(v) * f->em / face.units); };
    m.em = face.units;
    m.rise = 1;
    m.ascent = m.mac_ascent = px(face.ascent);
    m.descent = m.mac_descent = -px(face.descent);
    m.gap = m.mac_gap = std::max(0, px(face.gap));
    m.left = px(face.left);
    m.right = px(face.right);
    m.top = px(face.top);
    m.bottom = px(face.bottom);
    m.underline_size = std::max(1, px(face.thickness));
    m.underline_pos = px(face.underline);
    memcpy(m.panose, face.panose, sizeof(m.panose));
    m.selection = face.selection;
    m.type = face.type;
    m.sub_x = px(face.sub_x);
    m.sub_y = px(face.sub_y);
    m.sub_dx = px(face.sub_dx);
    m.sub_dy = px(face.sub_dy);
    m.super_x = px(face.super_x);
    m.super_y = px(face.super_y);
    m.super_dx = px(face.super_dx);
    m.super_dy = px(face.super_dy);
    m.strike_size = std::max(1, px(face.strike_size));
    m.strike_pos = px(face.strike);
    m.cap = std::max(0, px(face.cap));
    m.xheight = std::max(0, px(face.xheight));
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
    auto f = selected(lookup_dc(c.arg(0)));
    if (!f) return 0;
    auto out = gp<u8>(c.arg(1));
    memcpy(out, &f->metric, sizeof(TextMetric));
    memset(out + sizeof(TextMetric), 0, size - sizeof(TextMetric));
    return 1;
}

NTSYS(NtGdiGetTextFaceW) {
    auto guard = lock_gdi();
    auto f = selected(lookup_dc(c.arg(0)));
    if (!f) return 0;
    auto face = f->face.family;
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
    auto f = selected(d);
    if (!f) return false;
    auto& metric = f->metric;
    if (d && d->submit == DC::Submit::MenuOwner)
        LOG_TRACE("[menu] height=%d ascent=%d descent=%d", metric.height, metric.ascent, metric.descent);
    int width;
    if (!text_run(*f, gp<char16_t>(c.arg(1)), count, width, c.arg32(extended ? 7 : 4) & 2,
                  nullptr, false, nullptr, 0, 0, false, -1, gp<i32>(dx), gp<i32>(fit), c.arg32(3))) return false;
    gp<i32>(dest)[0] = width;
    gp<i32>(dest)[1] = count ? metric.height : 0;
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
        auto f = selected(d);
        if (!f) return 0;
        auto image = d->target ? nullptr : lookup_bitmap(d->image);
        auto text = gp<char16_t>(c.arg(5));
        double x = i32(c.arg32(1)), y = i32(c.arg32(2));
        auto& font = f->metric;
        int width = 0;
        // Qt rasterizes individual glyphs into tight DIBs with TA_BASELINE.
        if ((a.alignment & 24) == 24) y -= font.ascent;
        else if (a.alignment & 8) y -= font.height;
        if (a.bk_mode == 2 || (a.alignment & 6)) {
            if (!text_run(*f, text, count, width, indexed, spacing, paired)) return 0;
            if ((a.alignment & 6) == 6) x -= width / 2;
            else if (a.alignment & 2) x -= width;
        }
        if (a.bk_mode == 2) {
            out.source(a.background);
            cairo_rectangle(cr,x,y,width,font.height);
            cairo_fill(cr);
        }
        out.source(a.text);
        if (!text_run(*f, text, count, width, indexed, spacing, paired, cr, x, y + font.ascent,
                      image && image->monochrome)) return 0;
        if (font.underline) cairo_rectangle(cr, x, y + font.ascent + 1, width, 1);
        if (font.strike) cairo_rectangle(cr, x, y + font.ascent * 2 / 3, width, 1);
        if (font.underline || font.strike) cairo_fill(cr);
    }
    return out.finish(d->clip);
}
}  // namespace

void clear_font_glyphs() {
    glyph_cache.clear();
    mask_cache.clear();
    mask_bytes = 0;
}

MenuExtent menu_text_extent(std::u16string_view text) {
    if (text.empty()) return {};
    auto guard = lock_gdi();
    constexpr auto font = menu_font(96);
    auto f = realize_font(font, 96);
    int width;
    if (!f || !text_run(*f, text.data(), text.size(), width)) return {};
    return {width, f->metric.height};
}

int menu_text_height(u32 dpi) {
    auto guard = lock_gdi();
    auto f = realize_font(menu_font(dpi), dpi);
    return f ? f->metric.height : 0;
}

void menu_text_draw(cairo_t* cr, std::u16string_view text, int x, int y, u32 color, int underline, u32 dpi) {
    if (text.empty()) return;
    auto guard = lock_gdi();
    auto f = realize_font(menu_font(dpi), dpi);
    if (!f) return;
    cairo_save(cr);
    // The current path is not part of Cairo's saved graphics state.
    auto path = cairo_has_current_point(cr) ? cairo_copy_path(cr) : nullptr;
    cairo_new_path(cr);
    color_source(cr, color);
    int width;
    text_run(*f, text.data(), text.size(), width, false, nullptr, false, cr, x, double(y) + f->metric.ascent,
             false, underline);
    cairo_new_path(cr);
    if (path) {
        cairo_append_path(cr, path);
        cairo_path_destroy(path);
    }
    cairo_restore(cr);
}
}  // namespace nt
