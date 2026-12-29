#pragma once
#include <ft2build.h>
#include FT_FREETYPE_H
#include "nt.hpp"

namespace nt {
// Borrowed under GDI lock. Set size before use; null if no installed face matches the glyph.
FT_Face font_face(const char16_t* name, int weight, bool italic, u32 codepoint = 0);
struct LogFont;
struct TextMetric;
struct CharWidthInfo { i32 min_a, min_c, min_d; };
static_assert(sizeof(CharWidthInfo) == 12);
// Resolve both dimensions of the em and optional device metrics in one lookup.
FT_Face sized_font_face(const LogFont&, u32 dpi, int& em, int& x_em, TextMetric* metric = nullptr,
                        CharWidthInfo* widths = nullptr);

// GDI accepts both the low byte and the U+F0xx mapping of a symbol font.
inline u32 font_glyph(FT_Face face, u32 ch) {
    if (ch < 256 && face->charmap && face->charmap->encoding == FT_ENCODING_MS_SYMBOL) {
        if (auto glyph = FT_Get_Char_Index(face, 0xf000 + ch)) return glyph;
    }
    return FT_Get_Char_Index(face, ch);
}
}  // namespace nt
