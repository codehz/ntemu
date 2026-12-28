#include "gdi_dc.hpp"
#include "font_catalog.hpp"
#include FT_TRUETYPE_TABLES_H
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <cmath>
#include <tuple>
#include <string_view>
#include <vector>
#include "fs.hpp"
#include "gdi_font.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
// GDI32Full walks byte strides. The metric offset is relative to the type
// field, not to the beginning of the record (also used by the ANSI thunk).
struct EnumRecord {
    u32 stride, metric_offset, type;
    LogFont font;
    char16_t full[64], style[32], script[32];
    TextMetric metric;
    u32 flags, em, cell, average;
    u32 unicode[4], codepages[2];
};
static_assert(offsetof(EnumRecord, font) == 12 && offsetof(EnumRecord, metric) == 360 && sizeof(EnumRecord) == 460);

struct Entry {
    std::string path;
    long index;
    std::u16string key;
    EnumRecord record;
    int ascent, descent, height, maximum;
};

struct Library {
    FT_Library lib{};
    Library() { FT_Init_FreeType(&lib); }
    ~Library() { if (lib) FT_Done_FreeType(lib); }
};

template<size_t N>
void copy_name(char16_t (&out)[N], std::u16string_view s) {
    auto n = std::min(N - 1, s.size());
    std::copy_n(s.data(), n, out);
    out[n] = 0;
}

EnumRecord describe(FT_Face face) {
    EnumRecord r{};
    r.stride = sizeof(r);
    r.metric_offset = offsetof(EnumRecord, metric) - offsetof(EnumRecord, type);
    r.type = 4; // TRUETYPE_FONTTYPE
    auto& f = r.font;
    auto& m = r.metric;
    auto family = widen(face->family_name);
    auto style = widen(face->style_name ? face->style_name : "Regular");
    copy_name(f.face, family);
    copy_name(r.style, style);
    copy_name(r.full, style == u"Regular" ? family : family + u" " + style);
    auto os = static_cast<TT_OS2*>(FT_Get_Sfnt_Table(face, ft_sfnt_os2));
    if (os && os->version == 0xffff) os = nullptr;
    if (os) {
        r.unicode[0] = os->ulUnicodeRange1;
        r.unicode[1] = os->ulUnicodeRange2;
        r.unicode[2] = os->ulUnicodeRange3;
        r.unicode[3] = os->ulUnicodeRange4;
        r.codepages[0] = os->ulCodePageRange1;
        r.codepages[1] = os->ulCodePageRange2;
        m.first = os->usFirstCharIndex;
        m.last = os->usLastCharIndex;
    }
    if (!r.codepages[0]) r.codepages[0] = FT_Get_Char_Index(face, 'A') ? 1 : 0x80000000;
    bool fixed = FT_IS_FIXED_WIDTH(face);
    f.pitch = fixed ? 0x31 : 0x22;
    m.pitch = fixed ? 0x36 : 0x27;
    m.weight = f.weight = os && os->usWeightClass ? os->usWeightClass : (face->style_flags & FT_STYLE_FLAG_BOLD ? 700 : 400);
    m.italic = f.italic = !!(face->style_flags & FT_STYLE_FLAG_ITALIC);
    m.replacement = u'?';
    m.space = u' ';
    r.flags = (m.italic ? 1 : 0) | (m.weight >= 700 ? 32 : 0);
    if (!r.flags) r.flags = 64;
    r.em = face->units_per_EM;
    r.cell = face->ascender - face->descender;
    r.average = os ? os->xAvgCharWidth : face->max_advance_width / 2;
    return r;
}

std::vector<Entry> discover() {
    namespace fs = std::filesystem;
    Library library;
    std::vector<Entry> fonts;
    if (!library.lib) return fonts;
    std::error_code ec;
    for (fs::directory_iterator it(fs::path(fs_root()) / "Windows/Fonts", ec), end; !ec && it != end; it.increment(ec)) {
        auto ext = upcase(widen(it->path().extension().string()));
        if (ext != u".TTF" && ext != u".TTC" && ext != u".OTF" && ext != u".OTC") continue;
        if (!it->is_regular_file(ec)) continue;
        for (long index = 0, count = 1; index < count; ++index) {
            FT_Face face;
            if (FT_New_Face(library.lib, it->path().c_str(), index, &face)) continue;
            count = face->num_faces;
            if (face->family_name && FT_IS_SCALABLE(face) && face->units_per_EM) {
                auto record = describe(face);
                fonts.push_back({it->path().string(), index, upcase(record.font.face), record,
                                 face->ascender, -face->descender, face->height, face->max_advance_width});
            }
            FT_Done_Face(face);
        }
    }
    std::sort(fonts.begin(), fonts.end(), [](const Entry& a, const Entry& b) {
        auto order = [](const Entry& e) {
            auto& f = e.record.font;
            return std::tuple(std::u16string_view(e.key), f.italic, std::abs(f.weight - 400), std::string_view(e.path), e.index);
        };
        return order(a) < order(b);
    });
    return fonts;
}

const std::vector<Entry>& catalog() {
    static const auto fonts = discover();
    return fonts;
}

struct Faces : Library {
    std::vector<FT_Face> faces = std::vector<FT_Face>(catalog().size());
    ~Faces() { for (auto face : faces) if (face) FT_Done_Face(face); }
    FT_Face get(const Entry& e) {
        auto& face = faces[&e - catalog().data()];
        if (!face) {
            if (FT_New_Face(lib, e.path.c_str(), e.index, &face)) return nullptr;
            if (!face->charmap) FT_Select_Charmap(face, FT_ENCODING_MS_SYMBOL);
        }
        return face;
    }
};

// OS/2 ulCodePageRange1 bit -> Windows charset and ENUMLOGFONTEX script.
constexpr struct { int bit; u8 charset; const char16_t* script; } scripts[] = {
    {0, 0, u"Western"}, {1, 238, u"Central European"}, {2, 204, u"Cyrillic"},
    {3, 161, u"Greek"}, {4, 162, u"Turkish"}, {5, 177, u"Hebrew"}, {6, 178, u"Arabic"},
    {7, 186, u"Baltic"}, {8, 163, u"Vietnamese"}, {16, 222, u"Thai"}, {17, 128, u"Japanese"},
    {18, 134, u"Chinese GB2312"}, {19, 129, u"Hangul"}, {20, 136, u"Chinese Big5"},
    {21, 130, u"Johab"}, {31, 2, u"Symbol"}
};
}  // namespace

FT_Face font_face(const char16_t* name, int weight, bool italic, u32 codepoint) {
    // Access serialized by the GDI table lock. Cairo can retain a scaled
    // font beyond the lifetime of the guest thread that created it.
    static Faces cache;
    if (!cache.lib) return nullptr;
    auto key = upcase(name ? name : u"");
    if (key.empty() || key == u"MS SHELL DLG" || key == u"MS SHELL DLG 2") key = u"SEGOE UI";
    weight = weight ? std::clamp(weight, 1, 1000) : 400;
    FT_Face match = nullptr;
    int best = 10000;
    for (const auto& e : catalog()) {
        auto& f = e.record.font;
        int score = (e.key == key ? 0 : e.key == u"SEGOE UI" ? 2000 : 4000)
                    + (italic != bool(f.italic) ? 1000 : 0) + std::abs(f.weight - weight);
        if (score >= best) continue;
        auto face = cache.get(e);
        if (!face || (codepoint && !font_glyph(face, codepoint))) continue;
        match = face;
        best = score;
        if (!score) break;
    }
    return match;
}

NTSYS(NtGdiEnumFonts) {
    u32 dpi;
    {
        auto guard = gdi_detail::lock_gdi();
        auto d = gdi_detail::lookup_dc(c.arg(0));
        if (!d) return 0;
        dpi = d->dpi;
    }
    const int em = font_px(16, dpi);
    auto& vm = AddressSpace::get();
    u32 mode = c.arg32(1), count = c.arg32(3);
    u64 name = c.arg(4), size = c.arg(6), out = c.arg(7);
    u8 charset = c.arg32(5);
    if (!c.arg(0) || mode < 1 || mode > 3 || !vm.writable(size, 4)) return 0;
    std::u16string key;
    if (count) {
        if (count > 32 || !vm.readable(name, count * 2)) return 0;
        auto p = gp<char16_t>(name);
        key = upcase(std::u16string(p, std::find(p, p + count, u'\0')));
    }
    // First call queries bytes; the second supplies that capacity. Stage
    // records so insufficient capacity never exposes a partial callback list.
    std::vector<EnumRecord> records;
    std::u16string_view previous;
    for (auto& e : catalog()) {
        if (key.empty() ? previous == e.key : key != e.key) continue;
        for (auto& s : scripts) {
            if (charset != 1 && charset != s.charset) continue;
            if (!(e.record.codepages[0] & (1u << s.bit))) continue;
            auto& r = records.emplace_back(e.record);
            // Cache design units, not metrics rounded at the first caller's DPI.
            auto px = [&](int n) { return int(std::lround(double(n) * em / r.em)); };
            auto& m = r.metric;
            m.xdpi = m.ydpi = dpi;
            m.ascent = std::max(1, px(e.ascent));
            m.descent = std::max(0, px(e.descent));
            m.height = r.font.height = m.ascent + m.descent;
            m.internal = std::max(0, m.height - em);
            m.external = std::max(0, px(e.height) - m.height);
            m.maximum = std::max(1, px(e.maximum));
            m.average = r.font.width = std::max(1, px(r.average));
            r.font.charset = r.metric.charset = s.charset;
            copy_name(r.script, s.script);
            previous = e.key;
            if (mode != 3) break;
        }
    }
    if (records.size() > UINT32_MAX / sizeof(EnumRecord)) return 0;
    u32 bytes = records.size() * sizeof(EnumRecord);
    auto capacity = gp<u32>(size);
    bool fits = !out || *capacity >= bytes;
    *capacity = bytes;
    if (out && bytes) {
        if (!fits || !vm.writable(out, bytes)) return 0;
        std::memcpy(gp<void>(out), records.data(), bytes);
    }
    return 1;
}
}  // namespace nt
