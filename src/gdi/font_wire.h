#pragma once

// Private, pointer-free mailbox shared with the embedded DirectWrite PE.
#ifdef __cplusplus
namespace nt {
using FontChar = char16_t;
#else
typedef unsigned short FontChar;
#endif

enum FontOp { FontEnum, FontMatch, FontSize, FontGlyphs, FontBitmap, FontData };
enum { FontBatch = 256, FontBytes = 4 * 1024 * 1024 };

typedef struct FontDescription {
    FontChar family[32], style[32], full[64];
    unsigned id, index, simulations, weight, italic, fixed, symbol;
    unsigned unicode[4], codepages[2], first, last;
    int units, ascent, descent, gap, average, maximum, min_a, min_c, min_d;
    int left, top, right, bottom, underline, thickness, strike, strike_size, cap, xheight;
    int sub_x, sub_y, sub_dx, sub_dy, super_x, super_y, super_dx, super_dy;
    unsigned char panose[10];
    unsigned short selection, type;
} FontDescription;

typedef struct FontGlyph {
    unsigned face, glyph;
    float advance, left, right; // pixel advance and signed side bearings
} FontGlyph;

typedef struct FontMessage {
    unsigned op, face;
    // Enum: zero-based ordinal, optional family filter, returns description. Match: family/weight/italic.
    FontChar family[32];
    unsigned ordinal, weight, italic;
    FontDescription desc;
    // Size: signed requested height (negative em, positive cell), outputs em and pixel metrics.
    int height, em, x_em, ascent, descent, gap;
    // Glyphs: same primary face and scale, optional fallback for Unicode, no remapping of indices.
    unsigned count, indexed, fallback, unhinted, natural;
    unsigned codes[FontBatch];
    FontGlyph glyphs[FontBatch];
    // Bitmap: face, glyph, em, x_em, mono, unhinted, natural, transform (row-major, y up).
    // Returns tight, top-down A8 coverage plus transformed cell increment.
    unsigned glyph, mono;
    float xx, xy, yx, yy;
    int left, top, width, rows, dx, dy;
    // Data: GDI tag (little endian; zero for font), offset, capacity; returns remaining size and copied bytes.
    unsigned tag, offset, capacity, remaining, bytes;
    unsigned char data[FontBytes];
} FontMessage;

#ifdef __cplusplus
// Serialized by lock_gdi; fill inputs immediately before calling font_request.
FontMessage* font_mailbox();
bool font_request(FontOp op);
} // namespace nt
#endif
