#pragma once
#include <ft2build.h>
#include FT_FREETYPE_H
#include "nt.hpp"

namespace nt {
// Borrowed under GDI lock. Set size before use; null if no installed face matches the glyph.
FT_Face font_face(const char16_t* name, int weight, bool italic, u32 codepoint = 0);
struct LogFont;
struct TextMetric;
// Resolve both the rasterizer's em and the optional GDI line metrics.
FT_Face sized_font_face(const LogFont&, u32 dpi, int& em, TextMetric* metric = nullptr);

// GDI accepts both the low byte and the U+F0xx mapping of a symbol font.
inline u32 font_glyph(FT_Face face, u32 ch) {
    if (ch < 256 && face->charmap && face->charmap->encoding == FT_ENCODING_MS_SYMBOL) {
        if (auto glyph = FT_Get_Char_Index(face, 0xf000 + ch)) return glyph;
    }
    return FT_Get_Char_Index(face, ch);
}
}  // namespace nt
