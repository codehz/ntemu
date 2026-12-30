#include "font_cache.h"
#include <span>
#include <cstring>
#include <string>
#include <string_view>
#include "font_catalog.hpp"
#include "abi/gdi_font.hpp"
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

// Submit the misses from one batch together. Indexed requests never pass
// through cmap or font fallback, including Uniscribe's floating-point ABCs.
bool glyphs(const RealizedFont& f, const u32* codes, u32 n, FontGlyph* out, bool indexed,
            bool fallback = false, bool unhinted = false, bool raw = false) {
    auto p = font_mailbox();
    if (!p) return false;
    p->face = f.face.id;
    p->em = f.em;
    p->x_em = f.x_em;
    p->natural = f.natural;
    p->indexed = indexed;
    p->fallback = fallback;
    p->unhinted = unhinted;
    u32 missing[FontBatch], count = 0;
    FontRead read;
    for (u32 i = 0; i < n; ++i) {
        if (auto hit = read.find(GlyphKey::metric(*p, codes[i]))) out[i] = hit->metric;
        else {
            missing[count] = i;
            p->codes[count++] = codes[i];
        }
    }
    read.release();
    if (count) {
        p->count = count;
        if (!font_request(FontGlyphs)) return false;
        for (u32 i = 0; i < count; ++i) out[missing[i]] = p->glyphs[i];
    }
    // Only round after lookup: GGO applies the transform before rounding.
    if (!raw && !unhinted) for (u32 i = 0; i < n; ++i) {
        auto& g = out[i];
        g.advance = std::round(g.advance);
        g.left = std::round(g.left);
        g.right = std::round(g.right);
    }
    return true;
}

struct Positioned {
    FontGlyph glyph;
    double x, y;
    bool underline;
};

struct MaskView {
    const FontMask* mask;
    const u8* data;
};

// Consume borrowed A8 rows synchronously, in layout order. A large batch
// may need more than one mailbox; never retain pointers across a refill.
template<class Consume>
bool masks(const RealizedFont& f, std::span<const Positioned> run, bool mono,
           bool unhinted, const i32* matrix, Consume consume) {
    auto p = font_mailbox();
    if (!p) return false;
    p->em = f.em;
    p->x_em = f.x_em;
    p->natural = f.natural;
    p->mono = mono;
    p->unhinted = unhinted;
    std::copy_n(matrix, 4, p->matrix);
    while (!run.empty()) {
        FontRead read;
        MaskView views[FontBatch];
        u32 slot[FontBatch], n = std::min<size_t>(run.size(), FontBatch);
        bool pinned = false;
        p->count = 0;
        for (u32 i = 0; i < n; ++i) {
            auto& g = run[i].glyph;
            if (auto hit = read.find(GlyphKey::bitmap(*p, g))) {
                views[i] = {&hit->mask, read.cache->arena};
                pinned = true;
                continue;
            }
            // Repeated characters require just one raster per batch.
            u32 j = 0;
            while (j < p->count && (p->glyphs[j].face != g.face || p->glyphs[j].glyph != g.glyph)) ++j;
            if (j == p->count) p->glyphs[p->count++] = g;
            slot[i] = j;
            views[i] = {nullptr, p->data};
        }
        if (!pinned) read.release();
        if (p->count && !font_request(FontBitmap)) return false;
        u32 i = 0;
        for (; i < n; ++i) {
            auto [mask, data] = views[i];
            if (!mask) {
                if (slot[i] >= p->count) break;
                mask = &p->masks[slot[i]];
            }
            if (!consume(run[i], *mask, data + mask->offset)) return false;
        }
        run = run.subspan(i);
    }
    return true;
}

struct Paint {
    cairo_t* cr;
    double x, y;
    bool mono;

    bool draw(const RealizedFont& f, std::span<const Positioned> run) const {
        static constexpr i32 identity[] = {65536, 0, 0, 65536};
        return masks(f, run, mono || f.mono, false, identity,
            [&](const Positioned& pos, const FontMask& m, const u8* data) {
                if (m.width && m.rows) {
                    // Cairo's source-only image API takes a non-const pointer.
                    auto image = cairo_image_surface_create_for_data(const_cast<u8*>(data), CAIRO_FORMAT_A8,
                                                                     m.width, m.rows, (m.width + 3) & ~3u);
                    cairo_mask_surface(cr, image, x + pos.x + m.left, y + pos.y - m.top);
                    cairo_surface_destroy(image);
                }
                if (pos.underline) {
                    cairo_rectangle(cr, x + pos.x, y + pos.y + 1, pos.glyph.advance, 1);
                    cairo_fill(cr);
                }
                return cairo_status(cr) == CAIRO_STATUS_SUCCESS;
            });
    }
};

struct Layout {
    bool indexed = false;
    const i32* spacing = nullptr;
    bool paired = false;
    i32* advances = nullptr;
    i32* fit = nullptr;
    i32 limit = 0;
    int underline = -1;
    int width = 0;
    u32 glyph_count = 0;
    bool resolve(const RealizedFont&, std::u16string_view, const Paint* = nullptr, Positioned* = nullptr);
};

// UTF-16 counts, cumulative extents and explicit advances belong to GDI,
// not to a second shaping pass over glyphs already laid out by Uniscribe.
bool Layout::resolve(const RealizedFont& f, std::u16string_view text, const Paint* paint, Positioned* save) {
    double x = 0, y = 0;
    auto dx = spacing;
    if (fit) *fit = 0;
    Positioned local[FontBatch];
    for (u32 i = 0; i < text.size();) {
        u32 codes[FontBatch], end[FontBatch], n = 0, start = i;
        FontGlyph batch[FontBatch];
        while (i < text.size() && n < FontBatch) {
            u32 ch = text[i++];
            if (!indexed && ch >= 0xd800 && ch <= 0xdbff && i < text.size() && text[i] >= 0xdc00 && text[i] <= 0xdfff)
                ch = 0x10000 + (ch - 0xd800) * 1024 + text[i++] - 0xdc00;
            else if (!indexed && ch >= 0xd800 && ch <= 0xdfff) ch = 0xfffd;
            codes[n] = ch;
            end[n++] = i;
        }
        if (!glyphs(f, codes, n, batch, indexed, !indexed)) return false;
        auto positions = save ? save : local;
        for (u32 j = 0; j < n; start = end[j++]) {
            if (save || paint)
                positions[j] = {batch[j], x, y, u32(underline) >= start && u32(underline) < end[j]};
            if (dx) {
                for (u32 k = start; k < end[j]; ++k) {
                    x += *dx++;
                    if (paired) y += *dx++;
                }
            } else x += batch[j].advance;
            if (advances) std::fill(advances + start, advances + end[j], std::lround(x));
            if (fit && x <= limit) *fit = end[j];
        }
        if (save) save += n;
        if (paint && !paint->draw(f, {positions, n})) return false;
        glyph_count += n;
    }
    width = std::lround(x);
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

u64 copy_outline(Call& c, const FontMask& mask, const u8* data, u32 format, int dx, int dy) {
    auto& vm = AddressSpace::get();
    u32 width = mask.width, rows = mask.rows;
    auto gm = gp<i32>(c.arg(3));
    gm[0] = width;
    gm[1] = rows;
    gm[2] = mask.left;
    gm[3] = mask.top;
    gm[4] = u16(dx) | (u32(u16(dy)) << 16);
    if (!format) return 0;
    u32 bytes = format == 1 ? (width + 7) / 8 : width;
    u32 stride = (bytes + 3) & ~3u;
    u64 size = u64(stride) * rows;
    if (!c.arg(5) || !c.arg32(4) || !size) return size;
    if (size > c.arg32(4) || !vm.writable(c.arg(5), size)) return invalid;
    for (u32 y = 0; y < rows; ++y) {
        auto src = data + y * ((width + 3) & ~3u);
        auto dest = gp<u8>(c.arg(5)) + y * stride;
        std::memset(dest, 0, stride);
        if (format == 1) {
            for (u32 x = 0; x < width; ++x) if (src[x]) dest[x/8] |= 0x80 >> (x % 8);
        } else for (u32 x = 0; x < width; ++x) dest[x] = ((src[x] << (2 * format - 6)) + 127) / 255;
    }
    return size;
}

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
    if (!f || !glyphs(*f, &ch, 1, &g, flags & 0x80, false, flags & 0x100, true)) return invalid;
    int dx = std::lround((mat[0] / 65536.f) * g.advance);
    int dy = std::lround(-(mat[1] / 65536.f) * g.advance);
    Positioned pos{g, 0, 0, false};
    u64 result = invalid;
    if (!masks(*f, {&pos, 1}, format == 1, flags & 0x100, mat,
               [&](const Positioned&, const FontMask& mask, const u8* data) {
                   result = copy_outline(c, mask, data, format, dx, dy);
                   return true;
               })) return invalid;
    return result;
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
    auto& design = face.design;
    auto px = [&](int v) -> i32 { return std::lround(double(v) * f->em / design.designUnitsPerEm); };
    m.em = design.designUnitsPerEm;
    m.rise = 1;
    m.ascent = m.mac_ascent = px(design.ascent);
    m.descent = m.mac_descent = -px(design.descent);
    m.gap = m.mac_gap = std::max(0, px(design.lineGap));
    m.left = px(design.glyphBoxLeft);
    m.right = px(design.glyphBoxRight);
    m.top = px(design.glyphBoxTop);
    m.bottom = px(design.glyphBoxBottom);
    m.underline_size = std::max(1, px(design.underlineThickness));
    m.underline_pos = px(design.underlinePosition);
    memcpy(m.panose, face.panose, sizeof(m.panose));
    m.selection = face.selection;
    m.type = face.type;
    m.sub_x = px(design.subscriptSizeX);
    m.sub_y = px(design.subscriptSizeY);
    m.sub_dx = px(design.subscriptPositionX);
    m.sub_dy = px(-design.subscriptPositionY);
    m.super_x = px(design.superscriptSizeX);
    m.super_y = px(design.superscriptSizeY);
    m.super_dx = px(design.superscriptPositionX);
    m.super_dy = px(design.superscriptPositionY);
    m.strike_size = std::max(1, px(design.strikethroughThickness));
    m.strike_pos = px(design.strikethroughPosition);
    m.cap = px(design.capHeight);
    m.xheight = px(design.xHeight);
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
    Layout layout{.indexed = bool(c.arg32(extended ? 7 : 4) & 2), .advances = gp<i32>(dx),
                  .fit = gp<i32>(fit), .limit = i32(c.arg32(3))};
    if (count && !layout.resolve(*f, {gp<char16_t>(c.arg(1)), count})) return false;
    gp<i32>(dest)[0] = layout.width;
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
        std::u16string_view text(gp<char16_t>(c.arg(5)), count);
        double x = i32(c.arg32(1)), y = i32(c.arg32(2));
        auto& font = f->metric;
        Layout layout{indexed, spacing, paired};
        auto& width = layout.width;
        // Qt rasterizes individual glyphs into tight DIBs with TA_BASELINE.
        if ((a.alignment & 24) == 24) y -= font.ascent;
        else if (a.alignment & 8) y -= font.height;
        Positioned local[FontBatch];
        std::unique_ptr<Positioned[]> storage;
        Positioned* run = nullptr;
        if (a.bk_mode == 2 || (a.alignment & 6)) {
            if (count > FontBatch) storage.reset(new Positioned[count]);
            run = storage ? storage.get() : local;
            if (!layout.resolve(*f, text, nullptr, run)) return 0;
            if ((a.alignment & 6) == 6) x -= width / 2;
            else if (a.alignment & 2) x -= width;
        }
        if (a.bk_mode == 2) {
            out.source(a.background);
            cairo_rectangle(cr,x,y,width,font.height);
            cairo_fill(cr);
        }
        out.source(a.text);
        Paint paint{cr, x, y + font.ascent, image && image->monochrome};
        if (run ? !paint.draw(*f, {run, layout.glyph_count}) : !layout.resolve(*f, text, &paint)) return 0;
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
    auto f = realize_font(font, 96);
    Layout layout;
    if (!f || !layout.resolve(*f, text)) return {};
    return {layout.width, f->metric.height};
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
    Paint paint{cr, double(x), double(y) + f->metric.ascent, false};
    Layout{.underline = underline}.resolve(*f, text, &paint);
    cairo_new_path(cr);
    if (path) {
        cairo_append_path(cr, path);
        cairo_path_destroy(path);
    }
    cairo_restore(cr);
}
}  // namespace nt
