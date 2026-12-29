#pragma once

// Private ABI between the freestanding PE theme publisher and USER.
// A nonzero state count identifies an IST_SIZE glyph strip. Absent
// MINSIZE defaults to the dimensions of one state, not the whole strip.
typedef struct ThemeSizeRule {
    unsigned states, min_width, min_height, min_dpi;
} ThemeSizeRule;

// GetThemeStream and GetThemeRect results in the theme publisher only.
typedef struct CaptionAtlas {
    const void* png;
    unsigned bytes;
    struct { int left, top, right, bottom; } rect[2][4][4]; // light/dark, DPI, DFCS glyph
} CaptionAtlas;

#ifdef __cplusplus
namespace nt {
// Bounded, pointer-free snapshot. A single DPI/color bank fits one RPC.
struct CaptionGlyphs {
    struct Strip {
        unsigned width, height;
        unsigned pixels[4][24 * 20]; // premultiplied ARGB, one tightly packed cell per state
    } glyph[4];
};
} // namespace nt
#endif
