#include "font_host.h"
#include <string.h>

// The mailbox serializes calls, including the single-scalar fallback source.
typedef IDWriteTextAnalysisSource Source;
static WCHAR text[2];
static UINT32 length;

static HRESULT WINAPI query(Source* s, REFIID iid, void** out) {
    *out = IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteTextAnalysisSource) ? s : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static ULONG WINAPI permanent(Source* s) { return 1; }
static HRESULT WINAPI after(Source* s, UINT32 pos, const WCHAR** str, UINT32* n) {
    *str = pos < length ? text + pos : NULL;
    *n = *str ? length - pos : 0;
    return S_OK;
}
static HRESULT WINAPI before(Source* s, UINT32 pos, const WCHAR** str, UINT32* n) {
    *str = pos && pos <= length ? text : NULL;
    *n = *str ? pos : 0;
    return S_OK;
}
static DWRITE_READING_DIRECTION WINAPI direction(Source* s) { return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT WINAPI locale(Source* s, UINT32 pos, UINT32* n, const WCHAR** name) {
    *n = pos < length ? length - pos : 0;
    static WCHAR language[LOCALE_NAME_MAX_LENGTH];
    if (!language[0]) GetUserDefaultLocaleName(language, LOCALE_NAME_MAX_LENGTH);
    *name = language;
    return S_OK;
}
static HRESULT WINAPI substitution(Source* s, UINT32 pos, UINT32* n, IDWriteNumberSubstitution** sub) {
    *n = pos < length ? length - pos : 0;
    *sub = NULL;
    return S_OK;
}

static unsigned candidate(IDWriteFont* font, UINT32 ch, UINT16* glyph) {
    BOOL has;
    if (FAILED(IDWriteFont_HasCharacter(font, ch, &has)) || !has) return 0;
    unsigned id = store_font(font);
    IDWriteFontFace* face = id ? get_face(id) : NULL;
    UINT16 g;
    if (!face || FAILED(IDWriteFontFace_GetGlyphIndices(face, &ch, 1, &g)) || !g) return 0;
    *glyph = g;
    return id;
}

static unsigned substitute(UINT32 ch, UINT16* glyph) {
    static IDWriteTextAnalysisSourceVtbl methods = {query, permanent, permanent, after, before, direction, locale, substitution};
    static Source source = {&methods};
    if (ch > 0x10ffff || (ch >= 0xd800 && ch <= 0xdfff)) return 0;
    if (fallback) {
        length = ch < 0x10000 ? 1 : 2;
        text[0] = length == 1 ? ch : 0xd800 + ((ch - 0x10000) >> 10);
        text[1] = 0xdc00 + (ch & 1023);
        UINT32 mapped;
        FLOAT scale;
        IDWriteFont* font;
        if (SUCCEEDED(IDWriteFontFallback_MapCharacters(fallback, &source, 0, length, collection, NULL,
                DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                &mapped, &font, &scale)) && font) {
            unsigned id = candidate(font, ch, glyph);
            IDWriteFont_Release(font);
            if (id) return id;
        }
    }
    // A partial installation need not contain the family named by the system mapping.
    UINT32 families = IDWriteFontCollection_GetFontFamilyCount(collection);
    for (UINT32 i = 0; i < families; ++i) {
        IDWriteFontFamily* family;
        if (FAILED(IDWriteFontCollection_GetFontFamily(collection, i, &family))) continue;
        unsigned id = 0;
        UINT32 count = IDWriteFontFamily_GetFontCount(family);
        for (UINT32 j = 0; j < count && !id; ++j) {
            IDWriteFont* font;
            if (FAILED(IDWriteFontFamily_GetFont(family, j, &font))) continue;
            id = candidate(font, ch, glyph);
            IDWriteFont_Release(font);
        }
        IDWriteFontFamily_Release(family);
        if (id) return id;
    }
    return 0;
}

static BOOL measure(FontMessage* m, IDWriteFontFace* face, UINT16* indices, unsigned count, FontGlyph* out) {
    static DWRITE_GLYPH_METRICS metrics[FontBatch];
    HRESULT hr = m->unhinted ? IDWriteFontFace_GetDesignGlyphMetrics(face, indices, count, metrics, FALSE)
        : IDWriteFontFace_GetGdiCompatibleGlyphMetrics(face, m->em, 1, NULL, m->natural, indices, count, metrics, FALSE);
    if (FAILED(hr)) return FALSE;
    DWRITE_FONT_METRICS fm;
    IDWriteFontFace_GetMetrics(face, &fm);
    float scale = (float)m->x_em / fm.designUnitsPerEm;
    for (unsigned i = 0; i < count; ++i) {
        out[i].glyph = indices[i];
        out[i].advance = metrics[i].advanceWidth * scale;
        out[i].left = metrics[i].leftSideBearing * scale;
        out[i].right = metrics[i].rightSideBearing * scale;
    }
    return TRUE;
}

// Face IDs are stable across clients for the lifetime of this host. Hashes
// only select a slot; compare every word, including raw transform bits.
static unsigned hash_key(const unsigned* key, unsigned n) {
    unsigned hash = 0;
    for (unsigned i = 0; i < n; ++i) hash = (hash ^ key[i]) * 16777619u;
    return hash ^ (hash >> 16);
}

static BOOL same_key(const unsigned* a, const unsigned* b, unsigned n) {
    for (unsigned i = 0; i < n; ++i) if (a[i] != b[i]) return FALSE;
    return TRUE;
}

typedef struct {
    unsigned key[8];
    FontGlyph value;
} MetricEntry;

static BOOL glyphs(FontMessage* m, IDWriteFontFace* face) {
    static UINT16 indices[FontBatch];
    static MetricEntry cache[4096];
    static UINT32 codes[FontBatch];
    static unsigned positions[FontBatch], slots[FontBatch];
    static FontGlyph results[FontBatch];
    if (m->count > FontBatch) return FALSE;
    unsigned key[] = {m->face, m->em, m->x_em, m->unhinted, m->natural, m->indexed, m->fallback, 0};
    unsigned count = 0;
    for (unsigned i = 0; i < m->count; ++i) {
        key[7] = m->codes[i];
        unsigned slot = hash_key(key, 8) % 4096;
        if (same_key(cache[slot].key, key, 8)) {
            m->glyphs[i] = cache[slot].value;
        } else {
            positions[count] = i;
            slots[count] = slot;
            codes[count++] = m->codes[i];
        }
    }
    if (!count) return TRUE;
    if (!m->indexed && FAILED(IDWriteFontFace_GetGlyphIndices(face, codes, count, indices))) return FALSE;
    BOOL symbol = !m->indexed && IDWriteFontFace_IsSymbolFont(face);
    for (unsigned i = 0; i < count; ++i) {
        UINT32 ch = codes[i];
        unsigned id = 0;
        if (m->indexed) {
            if (ch > 0xffff) return FALSE;
            indices[i] = ch;
        } else {
            if (symbol && ch < 256) {
                UINT32 private_ch = 0xf000 + ch;
                UINT16 g;
                if (SUCCEEDED(IDWriteFontFace_GetGlyphIndices(face, &private_ch, 1, &g)) && g) indices[i] = g;
            }
            if (!indices[i] && m->fallback) id = substitute(ch, &indices[i]);
        }
        results[i].face = id ? id : m->face;
    }
    for (unsigned i = 0, end; i < count; i = end) {
        unsigned id = results[i].face;
        for (end = i + 1; end < count && results[end].face == id; ++end) {}
        if (!measure(m, id == m->face ? face : get_face(id), indices + i, end - i, results + i)) return FALSE;
    }
    for (unsigned i = 0; i < count; ++i) {
        MetricEntry* entry = &cache[slots[i]];
        key[7] = codes[i];
        memcpy(entry->key, key, sizeof(key));
        entry->value = results[i];
        m->glyphs[positions[i]] = results[i];
    }
    return TRUE;
}

static int pixel(float v) { return (int)(v < 0 ? v - .5f : v + .5f); }

typedef struct {
    unsigned key[11], offset;
    unsigned long long generation;
    int left, top, width, rows, dx, dy;
} RasterEntry;

static BOOL bitmap(FontMessage* m, IDWriteFontFace* face) {
    if (m->glyph > 0xffff) return FALSE;
    static RasterEntry cache[2048];
    static unsigned char pixels[1024 * 1024];
    static unsigned used;
    static unsigned long long generation = 1;
    unsigned key[11] = {m->face, m->em, m->x_em, m->unhinted, m->natural, m->mono, m->glyph};
    memcpy(key + 7, &m->xx, 4 * sizeof(float));
    RasterEntry* entry = &cache[hash_key(key, 11) % 2048];
    if (entry->generation == generation && same_key(entry->key, key, 11)) {
        m->left = entry->left;
        m->top = entry->top;
        m->width = entry->width;
        m->rows = entry->rows;
        m->dx = entry->dx;
        m->dy = entry->dy;
        memcpy(m->data, pixels + entry->offset, entry->width * entry->rows);
        return TRUE;
    }
    UINT16 index = m->glyph;
    FontGlyph g;
    if (!measure(m, face, &index, 1, &g)) return FALSE;
    m->dx = pixel(m->xx * g.advance);
    m->dy = pixel(-m->yx * g.advance);
    // Conjugate the y-up matrix by a vertical reflection for DirectWrite.
    float sx = (float)m->x_em / m->em;
    DWRITE_MATRIX matrix = {m->xx * sx, -m->yx * sx, -m->xy, m->yy, 0, 0};
    DWRITE_GLYPH_RUN run = {.fontFace = face, .fontEmSize = m->em, .glyphCount = 1, .glyphIndices = &index};
    DWRITE_RENDERING_MODE render = m->mono ? DWRITE_RENDERING_MODE_ALIASED : m->unhinted ? DWRITE_RENDERING_MODE_NATURAL
        : m->natural ? DWRITE_RENDERING_MODE_GDI_NATURAL : DWRITE_RENDERING_MODE_GDI_CLASSIC;
    DWRITE_MEASURING_MODE mode = m->unhinted ? DWRITE_MEASURING_MODE_NATURAL
        : m->natural ? DWRITE_MEASURING_MODE_GDI_NATURAL : DWRITE_MEASURING_MODE_GDI_CLASSIC;
    IDWriteGlyphRunAnalysis* analysis;
    if (FAILED(IDWriteFactory2_CreateGlyphRunAnalysis(factory, &run, &matrix, render, mode,
            m->unhinted ? DWRITE_GRID_FIT_MODE_DISABLED : DWRITE_GRID_FIT_MODE_ENABLED,
            DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0, 0, &analysis))) return FALSE;
    RECT r;
    DWRITE_TEXTURE_TYPE type = DWRITE_TEXTURE_ALIASED_1x1;
    BOOL ok = SUCCEEDED(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(analysis, type, &r));
    if (ok) {
        unsigned w = (unsigned)r.right - r.left, h = (unsigned)r.bottom - r.top;
        ok = w <= FontBytes && h <= FontBytes && (!h || w <= FontBytes / h);
        if (ok) {
            m->left = r.left;
            m->top = -r.top;
            m->width = w;
            m->rows = h;
            if (w && h) ok = SUCCEEDED(IDWriteGlyphRunAnalysis_CreateAlphaTexture(analysis, type, &r, m->data, w * h));
        }
    }
    IDWriteGlyphRunAnalysis_Release(analysis);
    if (!ok) return FALSE;
    unsigned bytes = m->width * m->rows;
    if (bytes > sizeof(pixels)) return TRUE;
    // Reuse the arena without clearing its bytes or walking stale slots.
    if (bytes > sizeof(pixels) - used) {
        ++generation;
        used = 0;
    }
    memcpy(entry->key, key, sizeof(key));
    entry->generation = generation;
    entry->offset = used;
    entry->left = m->left;
    entry->top = m->top;
    entry->width = m->width;
    entry->rows = m->rows;
    entry->dx = m->dx;
    entry->dy = m->dy;
    memcpy(pixels + used, m->data, bytes);
    used += bytes;
    return TRUE;
}

BOOL font_render(FontMessage* m) {
    IDWriteFontFace* face = get_face(m->face);
    if (!face || m->em <= 0 || m->x_em <= 0) return FALSE;
    if (m->op == FontGlyphs) return glyphs(m, face);
    return m->op == FontBitmap && bitmap(m, face);
}
