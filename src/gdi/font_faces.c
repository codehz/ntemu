#include "font_host.h"
#include <stddef.h>
#include <string.h>

// DirectWrite shares faces within the factory. Keep one reference per ID for
// the lifetime of the factory, including faces returned by font fallback.
static IDWriteFontFace* faces[4096];
static FontDescription descriptions[4096];
static unsigned face_count;

IDWriteFontFace* get_face(unsigned id) {
    return id && id <= face_count ? faces[id - 1] : NULL;
}

unsigned store_font(IDWriteFont* font) {
    IDWriteFontFace* face;
    if (FAILED(IDWriteFont_CreateFontFace(font, &face))) return 0;
    for (unsigned i = 0; i < face_count; ++i) {
        if (faces[i] == face) {
            IDWriteFontFace_Release(face);
            return i + 1;
        }
    }
    if (face_count == sizeof(faces) / sizeof(*faces)) {
        IDWriteFontFace_Release(face);
        return 0;
    }
    faces[face_count] = face;
    return ++face_count;
}

static unsigned be16(const BYTE* p) {
    return (p[0] << 8) | p[1];
}

static const BYTE* table(IDWriteFontFace* face, UINT32 tag, UINT32* size, void** ctx) {
    const void* data;
    BOOL exists;
    if (FAILED(IDWriteFontFace_TryGetFontTable(face, tag, &data, size, ctx, &exists)) || !exists) return NULL;
    return data;
}

static void read_tables(IDWriteFontFace* face, FontDescription* d) {
    UINT32 size;
    void* ctx;
    const BYTE* p = table(face, DWRITE_MAKE_OPENTYPE_TAG('O','S','/','2'), &size, &ctx);
    if (p) {
        if (size >= 68) {
            d->average = (INT16)be16(p + 2);
            d->type = be16(p + 8);
            d->selection = be16(p + 62);
            d->first = be16(p + 64);
            d->last = be16(p + 66);
        }
        IDWriteFontFace_ReleaseFontTable(face, ctx);
    }
    unsigned count = 0;
    p = table(face, DWRITE_MAKE_OPENTYPE_TAG('h','h','e','a'), &size, &ctx);
    if (p) {
        if (size >= 36) {
            d->maximum = be16(p + 10);
            d->min_a = (INT16)be16(p + 12);
            d->min_c = (INT16)be16(p + 14);
            count = be16(p + 34);
        }
        IDWriteFontFace_ReleaseFontTable(face, ctx);
    }
    if (d->average <= 0) d->average = d->maximum > 1 ? d->maximum / 2 : 1;
    // Trailing short metrics repeat the last advance. MinD excludes marks.
    p = table(face, DWRITE_MAKE_OPENTYPE_TAG('h','m','t','x'), &size, &ctx);
    if (p) {
        if (count <= size / 4 && count <= IDWriteFontFace_GetGlyphCount(face)) {
            for (unsigned i = 0; i < count; ++i) {
                int advance = be16(p + 4*i);
                if (advance && (!d->min_d || advance < d->min_d)) d->min_d = advance;
            }
        }
        IDWriteFontFace_ReleaseFontTable(face, ctx);
    }
}

static void name(IDWriteLocalizedStrings* strings, WCHAR* dst, unsigned capacity) {
    UINT32 index;
    BOOL exists;
    if (FAILED(IDWriteLocalizedStrings_FindLocaleName(strings, L"en-us", &index, &exists)) || !exists) index = 0;
    WCHAR text[256];
    if (SUCCEEDED(IDWriteLocalizedStrings_GetString(strings, index, text, 256))) {
        unsigned i = 0;
        while (i + 1 < capacity && text[i]) {
            dst[i] = text[i];
            ++i;
        }
        dst[i] = 0;
    }
    IDWriteLocalizedStrings_Release(strings);
}

_Static_assert(sizeof(FontDesignMetrics) == sizeof(DWRITE_FONT_METRICS1), "design metrics size");
#define CHECK_METRIC(field) \
    _Static_assert(offsetof(FontDesignMetrics, field) == offsetof(DWRITE_FONT_METRICS1, field) && \
        __builtin_types_compatible_p(__typeof__(((FontDesignMetrics*)0)->field), \
                                     __typeof__(((DWRITE_FONT_METRICS1*)0)->field)), #field)
CHECK_METRIC(designUnitsPerEm);
CHECK_METRIC(ascent);
CHECK_METRIC(descent);
CHECK_METRIC(lineGap);
CHECK_METRIC(capHeight);
CHECK_METRIC(xHeight);
CHECK_METRIC(underlinePosition);
CHECK_METRIC(underlineThickness);
CHECK_METRIC(strikethroughPosition);
CHECK_METRIC(strikethroughThickness);
CHECK_METRIC(glyphBoxLeft);
CHECK_METRIC(glyphBoxTop);
CHECK_METRIC(glyphBoxRight);
CHECK_METRIC(glyphBoxBottom);
CHECK_METRIC(subscriptPositionX);
CHECK_METRIC(subscriptPositionY);
CHECK_METRIC(subscriptSizeX);
CHECK_METRIC(subscriptSizeY);
CHECK_METRIC(superscriptPositionX);
CHECK_METRIC(superscriptPositionY);
CHECK_METRIC(superscriptSizeX);
CHECK_METRIC(superscriptSizeY);
CHECK_METRIC(hasTypographicMetrics);
#undef CHECK_METRIC

static BOOL describe(IDWriteFont* font, unsigned id, FontDescription* d) {
    IDWriteFontFace* face = get_face(id);
    FONTSIGNATURE signature;
    if (FAILED(IDWriteGdiInterop1_GetFontSignature(interop, font, &signature))) return FALSE;
    memcpy(d->unicode, signature.fsUsb, sizeof(d->unicode));
    memcpy(d->codepages, signature.fsCsb, sizeof(d->codepages));

    IDWriteFont1* extended;
    if (FAILED(IDWriteFont_QueryInterface(font, &IID_IDWriteFont1, (void**)&extended))) return FALSE;
    DWRITE_FONT_METRICS1 metrics;
    DWRITE_PANOSE panose;
    IDWriteFont1_GetMetrics(extended, &metrics);
    IDWriteFont1_GetPanose(extended, &panose);
    d->fixed = IDWriteFont1_IsMonospacedFont(extended);
    IDWriteFont1_Release(extended);
    memcpy(&d->design, &metrics, sizeof(metrics));
    memcpy(d->panose, &panose, sizeof(d->panose));
    d->index = IDWriteFontFace_GetIndex(face);
    d->simulations = IDWriteFontFace_GetSimulations(face);
    d->weight = IDWriteFont_GetWeight(font);
    d->italic = IDWriteFont_GetStyle(font) != DWRITE_FONT_STYLE_NORMAL;
    IDWriteFontFamily* family;
    IDWriteLocalizedStrings* strings;
    BOOL exists;
    if (FAILED(IDWriteFont_GetFontFamily(font, &family))) return FALSE;
    if (SUCCEEDED(IDWriteFontFamily_GetFamilyNames(family, &strings))) name(strings, d->family, 32);
    IDWriteFontFamily_Release(family);
    if (SUCCEEDED(IDWriteFont_GetFaceNames(font, &strings))) name(strings, d->style, 32);
    if (SUCCEEDED(IDWriteFont_GetInformationalStrings(font, DWRITE_INFORMATIONAL_STRING_FULL_NAME,
                                                     &strings, &exists)) && exists) name(strings, d->full, 64);
    if (!d->full[0]) memcpy(d->full, d->family, sizeof(d->family));
    read_tables(face, d);
    d->id = id;
    return TRUE;
}

static IDWriteFontFamily* family_at(const WCHAR* family, UINT32 index) {
    if (family[0]) {
        BOOL exists;
        if (FAILED(IDWriteFontCollection_FindFamilyName(collection, family, &index, &exists)) || !exists) return NULL;
    }
    IDWriteFontFamily* result;
    if (index >= IDWriteFontCollection_GetFontFamilyCount(collection) ||
        FAILED(IDWriteFontCollection_GetFontFamily(collection, index, &result))) return NULL;
    return result;
}

static IDWriteFont* select_font(FontMessage* m) {
    BOOL enumerate = m->op == FontEnum;
    m->family[31] = 0;
    unsigned weight = enumerate || !m->weight ? DWRITE_FONT_WEIGHT_NORMAL : m->weight;
    BOOL italic = !enumerate && m->italic;
    IDWriteFontFamily* family = enumerate || m->family[0] ? family_at(m->family, m->ordinal) : NULL;
    IDWriteFont* font = NULL;
    // LOGFONT also accepts localized GDI aliases outside the collection's family names.
    if (!family && !enumerate) {
        if (m->family[0]) {
            LOGFONTW lf = {.lfWeight = weight, .lfItalic = italic, .lfCharSet = DEFAULT_CHARSET};
            memcpy(lf.lfFaceName, m->family, sizeof(lf.lfFaceName));
            if (SUCCEEDED(IDWriteGdiInterop1_CreateFontFromLOGFONT(interop, &lf, collection, &font))) return font;
        }
        family = family_at(L"Segoe UI", 0);
    }
    if (!family) return NULL;
    HRESULT hr;
    if (enumerate && m->family[0]) {
        if (m->ordinal >= IDWriteFontFamily_GetFontCount(family)) {
            IDWriteFontFamily_Release(family);
            return NULL;
        }
        hr = IDWriteFontFamily_GetFont(family, m->ordinal, &font);
    } else {
        hr = IDWriteFontFamily_GetFirstMatchingFont(family, weight, DWRITE_FONT_STRETCH_NORMAL,
            italic ? DWRITE_FONT_STYLE_ITALIC : DWRITE_FONT_STYLE_NORMAL, &font);
    }
    IDWriteFontFamily_Release(family);
    return SUCCEEDED(hr) ? font : NULL;
}

static BOOL measure(IDWriteFontFace* face, int em, FontMessage* m) {
    DWRITE_FONT_METRICS g;
    if (FAILED(IDWriteFontFace_GetGdiCompatibleMetrics(face, em, 1, NULL, &g)) || !g.designUnitsPerEm) return FALSE;
    int units = g.designUnitsPerEm;
    m->em = em;
    m->ascent = (g.ascent * em + units / 2) / units;
    m->descent = (g.descent * em + units / 2) / units;
    m->gap = g.lineGap > 0 ? (g.lineGap * em + units / 2) / units : 0;
    return TRUE;
}

static BOOL size_font(IDWriteFontFace* face, FontMessage* m) {
    int height = m->height;
    if (height < -1024) height = -1024;
    if (height > 1024) height = 1024;
    if (height < 0) return measure(face, -height, m);
    // Start at the scalable ratio, then fit the actual hinted cell (excluding external leading).
    const FontDesignMetrics* g = &m->desc.design;
    int cell = g->ascent + g->descent;
    if (!cell) return FALSE;
    int em = (height * g->designUnitsPerEm + cell / 2) / cell;
    if (em < 1) em = 1;
    if (em > 1024) em = 1024;
    if (!measure(face, em, m)) return FALSE;
    while (m->ascent + m->descent > height && em > 1) {
        if (!measure(face, --em, m)) return FALSE;
    }
    while (m->ascent + m->descent < height && em < 1024) {
        if (!measure(face, ++em, m)) return FALSE;
        if (m->ascent + m->descent > height) return measure(face, em - 1, m);
    }
    return TRUE;
}

static IDWriteFontFileStream* file_stream(IDWriteFontFace* face) {
    IDWriteFontFile* file;
    UINT32 count = 1;
    if (FAILED(IDWriteFontFace_GetFiles(face, &count, &file)) || count != 1) return NULL;
    IDWriteFontFileLoader* loader;
    IDWriteFontFileStream* stream = NULL;
    const void* key;
    UINT32 size;
    if (SUCCEEDED(IDWriteFontFile_GetReferenceKey(file, &key, &size)) &&
        SUCCEEDED(IDWriteFontFile_GetLoader(file, &loader))) {
        if (FAILED(IDWriteFontFileLoader_CreateStreamFromKey(loader, key, size, &stream))) stream = NULL;
        IDWriteFontFileLoader_Release(loader);
    }
    IDWriteFontFile_Release(file);
    return stream;
}

static BOOL data_range(FontMessage* m, UINT64 size) {
    if (m->offset > size || size - m->offset > 0xffffffffu) return FALSE;
    m->remaining = (unsigned)(size - m->offset);
    m->bytes = m->capacity < m->remaining ? m->capacity : m->remaining;
    if (m->bytes > FontBytes) m->bytes = FontBytes;
    return TRUE;
}

static BOOL font_data(IDWriteFontFace* face, FontMessage* m) {
    void* ctx;
    if (m->tag) {
        UINT32 size;
        const BYTE* p = table(face, m->tag, &size, &ctx);
        if (!p) return FALSE;
        BOOL ok = data_range(m, size);
        if (ok && m->bytes) memcpy(m->data, p + m->offset, m->bytes);
        IDWriteFontFace_ReleaseFontTable(face, ctx);
        return ok;
    }
    IDWriteFontFileStream* stream = file_stream(face);
    if (!stream) return FALSE;
    UINT64 size;
    BOOL ok = SUCCEEDED(IDWriteFontFileStream_GetFileSize(stream, &size)) && data_range(m, size);
    if (ok && m->bytes) {
        const void* p;
        ok = SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(stream, &p, m->offset, m->bytes, &ctx));
        if (ok) {
            memcpy(m->data, p, m->bytes);
            IDWriteFontFileStream_ReleaseFileFragment(stream, ctx);
        }
    }
    IDWriteFontFileStream_Release(stream);
    return ok;
}

BOOL font_catalog(FontMessage* m) {
    if (m->op == FontEnum || m->op == FontRealize) {
        if (!m->height) return FALSE;
        IDWriteFont* font = select_font(m);
        if (!font) return FALSE;
        unsigned id = store_font(font);
        FontDescription* d = id ? &descriptions[id - 1] : NULL;
        BOOL ok = d && (d->id || describe(font, id, d));
        IDWriteFont_Release(font);
        if (!ok) return FALSE;
        m->desc = *d;
        if (size_font(get_face(id), m)) return TRUE;
        // Enumeration must distinguish an unsizable face from the end of the collection.
        m->em = 0;
        return m->op == FontEnum;
    }
    IDWriteFontFace* face = get_face(m->face);
    return face && m->op == FontData && font_data(face, m);
}
