#include "gdi_dc.hpp"
#include "font_catalog.hpp"
#include <map>
#include <algorithm>
#include <cstring>
#include <cmath>
#include <string_view>
#include <vector>
#include "fs.hpp"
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

template<size_t N>
void copy_name(char16_t (&out)[N], std::u16string_view s) {
    auto n = std::min(N - 1, s.size());
    std::copy_n(s.data(), n, out);
    out[n] = 0;
}

bool size_font(RealizedFont& r, const LogFont& f, u32 dpi) {
    auto p = font_mailbox();
    const auto& face = r.face;
    if (!p || !face.id || face.units <= 0 || face.average <= 0) return false;
    p->face = face.id;
    p->height = f.height ? std::clamp(f.height, -1024, 1024) : -font_px(14, dpi);
    if (!font_request(FontSize) || p->em <= 0 || p->em > 1024) return false;
    r.em = r.x_em = p->em;
    if (f.width) {
        int width = std::abs(std::clamp(f.width, -1024, 1024));
        r.x_em = std::clamp<int>(std::lround(double(width) * face.units / face.average), 1, 65535);
    }
    r.natural = f.quality == 6;
    r.mono = f.quality == 3;
    auto& m = r.metric;
    m.ascent = p->ascent;
    m.descent = p->descent;
    m.height = m.ascent + m.descent;
    m.internal = std::max(0, m.height - r.em);
    m.external = std::max(0, p->gap);
    m.average = std::max(1, r.horizontal(face.average));
    m.maximum = std::max(m.average, r.horizontal(face.maximum));
    m.weight = face.weight;
    m.xdpi = m.ydpi = dpi;
    m.first = face.first;
    m.last = face.last;
    m.replacement = u'?';
    m.space = u' ';
    m.italic = face.italic;
    m.underline = f.underline;
    m.strike = f.strike;
    m.pitch = (face.fixed ? 0x36 : 0x27);
    m.charset = f.charset == 1 ? 0 : f.charset;
    return true;
}

// OS/2 ulCodePageRange1 bit -> Windows charset and ENUMLOGFONTEX script.
constexpr struct { int bit; u8 charset; const char16_t* script; } scripts[] = {
    {0, 0, u"Western"}, {1, 238, u"Central European"}, {2, 204, u"Cyrillic"},
    {3, 161, u"Greek"}, {4, 162, u"Turkish"}, {5, 177, u"Hebrew"}, {6, 178, u"Arabic"},
    {7, 186, u"Baltic"}, {8, 163, u"Vietnamese"}, {16, 222, u"Thai"}, {17, 128, u"Japanese"},
    {18, 134, u"Chinese GB2312"}, {19, 129, u"Hangul"}, {20, 136, u"Chinese Big5"},
    {21, 130, u"Johab"}, {31, 2, u"Symbol"}
};

} // namespace

int RealizedFont::horizontal(int units) const {
    return std::lround(double(units) * x_em / face.units);
}

const RealizedFont* realize_font(const LogFont& f, u32 dpi) {
    // HFONTs may be deleted and reused; cache the logical request, not the handle.
    struct Key {
        LogFont font;
        u32 dpi;
        bool operator<(const Key& b) const { return std::memcmp(this, &b, sizeof(Key)) < 0; }
    } key{f, dpi};
    static std::map<Key, RealizedFont> cache;
    static u64 generation;
    auto current = font_session();
    if (!current) return nullptr;
    if (current != generation) {
        cache.clear();
        clear_font_glyphs();
        generation = current;
    }
    if (auto it = cache.find(key); it != cache.end()) return &it->second;
    auto p = font_mailbox();
    if (!p) return nullptr;
    copy_name(p->family, f.face);
    p->weight = f.weight ? std::clamp(f.weight, 1, 1000) : 400;
    p->italic = !!f.italic;
    if (!font_request(FontMatch)) return nullptr;
    RealizedFont r{p->desc, {}, 0, 0, false, false};
    if (!size_font(r, f, dpi)) return nullptr;
    if (f.height == font_px(system_font.height, dpi) && f.width == font_px(system_font.width, dpi) &&
        f.weight == system_font.weight && upcase(f.face) == u"SYSTEM" && !f.italic && !f.underline && !f.strike)
        r.metric = scaled_system_metric(dpi);
    if (cache.size() >= 512) cache.clear();
    return &cache.emplace(key, r).first->second;
}

NTSYS(NtGdiEnumFonts) {
    auto guard = gdi_detail::lock_gdi();
    auto dc = gdi_detail::lookup_dc(c.arg(0));
    if (!dc) return 0;
    u32 dpi = dc->dpi;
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
    if (!font_session()) return 0;
    for (u32 i = 0; ; ++i) {
        auto p = font_mailbox();
        if (!p) return 0;
        copy_name(p->family, key);
        p->ordinal = i;
        if (!font_request(FontEnum)) break;
        RealizedFont font{p->desc, {}, 0, 0, false, false};
        auto& face = font.face;
        LogFont lf{};
        lf.height = -font_px(16, dpi);
        if (!size_font(font, lf, dpi)) continue;
        for (auto& s : scripts) {
            if (charset != 1 && charset != s.charset) continue;
            if (!(face.codepages[0] & (1u << s.bit))) continue;
            auto& r = records.emplace_back();
            r.stride = sizeof(r);
            r.metric_offset = offsetof(EnumRecord, metric) - offsetof(EnumRecord, type);
            r.type = 4;
            r.metric = font.metric;
            r.font.height = r.metric.height;
            r.font.width = r.metric.average;
            r.font.weight = face.weight;
            r.font.italic = face.italic;
            r.font.pitch = face.fixed ? 0x31 : 0x22;
            r.font.charset = r.metric.charset = s.charset;
            r.flags = (face.italic ? 1 : 0) | (face.weight >= 700 ? 32 : 0);
            if (!r.flags) r.flags = 64;
            r.em = face.units;
            r.cell = face.ascent + face.descent;
            r.average = face.average;
            std::copy_n(face.unicode, 4, r.unicode);
            std::copy_n(face.codepages, 2, r.codepages);
            copy_name(r.font.face, face.family);
            copy_name(r.full, face.full);
            copy_name(r.style, face.style);
            copy_name(r.script, s.script);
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
