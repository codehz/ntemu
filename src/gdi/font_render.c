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

static BOOL glyphs(FontMessage* m, IDWriteFontFace* face) {
    static UINT16 indices[FontBatch];
    unsigned count = m->count;
    if (!count) return TRUE;
    if (!m->indexed && FAILED(IDWriteFontFace_GetGlyphIndices(face, m->codes, count, indices))) return FALSE;
    BOOL symbol = !m->indexed && IDWriteFontFace_IsSymbolFont(face);
    for (unsigned i = 0; i < count; ++i) {
        UINT32 ch = m->codes[i];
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
        m->glyphs[i].face = id ? id : m->face;
    }
    for (unsigned i = 0, end; i < count; i = end) {
        unsigned id = m->glyphs[i].face;
        for (end = i + 1; end < count && m->glyphs[end].face == id; ++end) {}
        if (!measure(m, id == m->face ? face : get_face(id), indices + i, end - i, m->glyphs + i)) return FALSE;
    }
    return TRUE;
}

static BOOL bitmap(FontMessage* m, unsigned i, unsigned* used) {
    IDWriteFontFace* face = get_face(m->glyphs[i].face);
    if (!face || m->glyphs[i].glyph > 0xffff) return FALSE;
    UINT16 index = m->glyphs[i].glyph;
    // Conjugate the y-up matrix by a vertical reflection for DirectWrite.
    float sx = (float)m->x_em / m->em;
    const int* a = m->matrix;
    DWRITE_MATRIX matrix = {a[0]/65536.f * sx, -(a[1]/65536.f) * sx, -(a[2]/65536.f), a[3]/65536.f, 0, 0};
    DWRITE_GLYPH_RUN run = {.fontFace = face, .fontEmSize = m->em, .glyphCount = 1, .glyphIndices = &index};
    // Fitting horizontal strokes to whole rows defeats symmetric smoothing.
    // Keep GDI advances for layout, but fit the outline only for 1-bit masks.
    DWRITE_RENDERING_MODE render = m->mono ? DWRITE_RENDERING_MODE_ALIASED : DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC;
    DWRITE_MEASURING_MODE mode = m->unhinted ? DWRITE_MEASURING_MODE_NATURAL
        : m->natural ? DWRITE_MEASURING_MODE_GDI_NATURAL : DWRITE_MEASURING_MODE_GDI_CLASSIC;
    IDWriteGlyphRunAnalysis* analysis;
    if (FAILED(IDWriteFactory2_CreateGlyphRunAnalysis(factory, &run, &matrix, render, mode,
            m->mono && !m->unhinted ? DWRITE_GRID_FIT_MODE_ENABLED : DWRITE_GRID_FIT_MODE_DISABLED,
            DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE, 0, 0, &analysis))) return FALSE;
    RECT r;
    DWRITE_TEXTURE_TYPE type = DWRITE_TEXTURE_ALIASED_1x1;
    BOOL ok = SUCCEEDED(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(analysis, type, &r));
    if (ok) {
        unsigned w = (unsigned)r.right - r.left, h = (unsigned)r.bottom - r.top;
        unsigned stride = (w + 3) & ~3u;
        ok = w <= FontBytes && h <= FontBytes && (!h || stride <= (FontBytes - *used) / h);
        if (ok) {
            m->masks[i] = (FontMask){r.left, -r.top, w, h, *used};
            BYTE* dst = m->data + *used;
            if (w && h) ok = SUCCEEDED(IDWriteGlyphRunAnalysis_CreateAlphaTexture(analysis, type, &r, dst, w * h));
            // DirectWrite writes packed rows. Expand backwards in place for Cairo.
            if (ok && stride != w) for (unsigned y = h; y-- > 0; ) {
                memmove(dst + y * stride, dst + y * w, w);
                memset(dst + y * stride + w, 0, stride - w);
            }
            *used += stride * h;
        }
    }
    IDWriteGlyphRunAnalysis_Release(analysis);
    return ok;
}

BOOL font_render(FontMessage* m) {
    if (m->em <= 0 || m->x_em <= 0 || m->count > FontBatch) return FALSE;
    if (m->op == FontGlyphs) {
        IDWriteFontFace* face = get_face(m->face);
        return face && glyphs(m, face);
    }
    unsigned used = 0, i = 0;
    while (i < m->count && bitmap(m, i, &used)) ++i;
    m->count = i;
    return i != 0;
}
