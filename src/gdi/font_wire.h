#pragma once

// Private, pointer-free mailbox shared with the embedded DirectWrite PE.
#ifdef __cplusplus
#include <cstdint>
namespace nt {
using FontChar = char16_t;
#else
typedef unsigned short FontChar;
#endif

enum FontOp { FontEnum, FontRealize, FontGlyphs, FontBitmap, FontData };
enum { FontBatch = 256, FontBytes = 4 * 1024 * 1024 };
enum { FontNextRequest = 0x80202000 }; // private METHOD_BUFFERED IOCTL, embedded PE only

// Win32 DWRITE_FONT_METRICS1 layout, in design units (not device pixels).
typedef struct FontDesignMetrics {
    unsigned short designUnitsPerEm, ascent, descent;
    short lineGap;
    unsigned short capHeight, xHeight;
    short underlinePosition;
    unsigned short underlineThickness;
    short strikethroughPosition;
    unsigned short strikethroughThickness;
    short glyphBoxLeft, glyphBoxTop, glyphBoxRight, glyphBoxBottom;
    short subscriptPositionX, subscriptPositionY, subscriptSizeX, subscriptSizeY;
    short superscriptPositionX, superscriptPositionY, superscriptSizeX, superscriptSizeY;
    int hasTypographicMetrics;
} FontDesignMetrics;

typedef struct FontDescription {
    FontChar family[32], style[32], full[64];
    unsigned id, index, simulations, weight, italic, fixed;
    unsigned unicode[4], codepages[2], first, last;
    FontDesignMetrics design;
    int average, maximum, min_a, min_c, min_d;
    unsigned char panose[10];
    unsigned short selection, type;
} FontDescription;

typedef struct FontGlyph {
    unsigned face, glyph;
    float advance, left, right; // pixel advance and signed side bearings
} FontGlyph;

typedef struct FontMask {
    int left, top;
    unsigned width, rows, offset; // DWORD-aligned A8 rows in data[]
} FontMask;

typedef struct FontMessage {
    unsigned reading; // read-side critical section, owned by the GDI client
    unsigned op, face;
    // Enum: ordinal and optional family. Realize: family, weight, italic.
    FontChar family[32];
    unsigned ordinal, weight, italic;
    FontDescription desc;
    // Both take signed height (negative em, positive cell) and return pixel metrics.
    int height, em, x_em, ascent, descent, gap;
    // Glyphs: same primary face and scale, optional fallback for Unicode, no remapping of indices.
    unsigned count, indexed, fallback, unhinted, natural;
    unsigned codes[FontBatch];
    FontGlyph glyphs[FontBatch];
    // Bitmap: glyphs[] supplies face and glyph IDs. Return the prefix that
    // fits in data[], preserving order even when a large run must be split.
    unsigned mono;
    int matrix[4]; // GDI MAT2, 16.16, y up
    FontMask masks[FontBatch];
    // Data: GDI tag (little endian; zero for font), offset, capacity; returns remaining size and copied bytes.
    unsigned tag, offset, capacity, remaining, bytes;
    unsigned char data[FontBytes];
} FontMessage;

#ifdef __cplusplus
inline bool is_font_host = false;
FontMessage* next_font_request(unsigned char result);
std::uint64_t font_session();
// Serialized by lock_gdi; fill inputs immediately before calling font_request.
FontMessage* font_mailbox();
bool font_request(FontOp op);
} // namespace nt
#endif
