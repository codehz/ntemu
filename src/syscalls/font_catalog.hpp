#pragma once
#include <ft2build.h>
#include FT_FREETYPE_H
#include "nt.hpp"

namespace nt {
// Borrowed under GDI lock. Set size before use; null if no installed face matches the glyph.
FT_Face font_face(const char16_t* name, int weight, bool italic, u32 codepoint = 0);
}  // namespace nt
