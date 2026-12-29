#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dwrite_2.h>

int _fltused;
static void out(const char* s) {
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, lstrlenA(s), &n, NULL);
}
static void number(unsigned v) {
    char s[12];
    char* p = s + sizeof(s);
    *--p = 0;
    do { *--p = '0' + v % 10; } while ((v /= 10));
    out(p);
    out(" ");
}
#define CHECK(x) do { if (!(x)) { out(#x "\n"); ExitProcess(__LINE__); } } while (0)
#define HR(x) do { HRESULT hr = (x); if (FAILED(hr)) { number(hr); out(#x "\n"); ExitProcess(__LINE__); } } while (0)

static IDWriteFactory2* factory;
static void inspect(const WCHAR* path, UINT32 index, const BYTE* expected) {
    IDWriteFontFile* file;
    IDWriteFontFace* face;
    BOOL supported;
    DWRITE_FONT_FILE_TYPE type;
    DWRITE_FONT_FACE_TYPE kind;
    UINT32 count;
    HR(IDWriteFactory2_CreateFontFileReference(factory, path, NULL, &file));
    HR(IDWriteFontFile_Analyze(file, &supported, &type, &kind, &count));
    CHECK(supported && index < count);
    HR(IDWriteFactory2_CreateFontFace(factory, kind, 1, &file, index, 0, &face));
    UINT32 ch = 'W';
    UINT16 glyph;
    HR(IDWriteFontFace_GetGlyphIndices(face, &ch, 1, &glyph));
    CHECK(glyph);
    for (int em = 12; em <= 24; em += 3) {
        DWRITE_FONT_METRICS m;
        DWRITE_GLYPH_METRICS g;
        HR(IDWriteFontFace_GetGdiCompatibleMetrics(face, em, 1, NULL, &m));
        HR(IDWriteFontFace_GetGdiCompatibleGlyphMetrics(face, em, 1, NULL, FALSE, &glyph, 1, &g, FALSE));
        CHECK(m.designUnitsPerEm && g.advanceWidth);
        CHECK((m.ascent * em + m.designUnitsPerEm / 2) / m.designUnitsPerEm == *expected++);
        CHECK((m.descent * em + m.designUnitsPerEm / 2) / m.designUnitsPerEm == *expected++);
        CHECK((g.advanceWidth * em + m.designUnitsPerEm / 2) / m.designUnitsPerEm == *expected++);
    }
    DWRITE_GLYPH_RUN run = {.fontFace = face, .fontEmSize = 24, .glyphCount = 1, .glyphIndices = &glyph};
    IDWriteGlyphRunAnalysis* analysis;
    HR(IDWriteFactory2_CreateGlyphRunAnalysis(factory, &run, NULL, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC,
        DWRITE_MEASURING_MODE_GDI_CLASSIC, DWRITE_GRID_FIT_MODE_DISABLED, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE,
        0, 0, &analysis));
    RECT r;
    HR(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(analysis, DWRITE_TEXTURE_ALIASED_1x1, &r));
    BYTE buf[2048];
    UINT32 n = (r.right - r.left) * (r.bottom - r.top);
    CHECK(n && n <= sizeof(buf));
    HR(IDWriteGlyphRunAnalysis_CreateAlphaTexture(analysis, DWRITE_TEXTURE_ALIASED_1x1, &r, buf, n));
    UINT32 gray = 0;
    for (UINT32 i = 0; i < n; ++i) gray += buf[i] && buf[i] != 255;
    CHECK(gray);
    IDWriteGlyphRunAnalysis_Release(analysis);
    IDWriteFontFace_Release(face);
    IDWriteFontFile_Release(file);
}

void mainCRTStartup(void) {
    HR(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown**)&factory));
    // GDI classic pixel ascent, descent and 'W' advance for 9 pt at 96..192 DPI.
    inspect(L"C:\\Windows\\Fonts\\segoeui.ttf", 0, (BYTE[]){12,3,11, 16,4,14, 20,5,17, 24,6,20, 26,6,22});
    inspect(L"C:\\Windows\\Fonts\\msyh.ttc", 1, (BYTE[]){13,4,12, 16,4,15, 19,5,18, 22,6,21, 25,6,24});
    inspect(L"C:\\Windows\\Fonts\\arial.ttf", 0, (BYTE[]){12,3,11, 14,3,15, 17,4,17, 19,5,21, 21,6,23});
    IDWriteFontCollection* fonts;
    HR(IDWriteFactory2_GetSystemFontCollection(factory, &fonts, FALSE));
    CHECK(IDWriteFontCollection_GetFontFamilyCount(fonts));
    IDWriteGdiInterop* interop;
    IDWriteFont* font;
    static LOGFONTW lf = {.lfFaceName = L"Microsoft YaHei UI", .lfWeight = 400};
    HR(IDWriteFactory2_GetGdiInterop(factory, &interop));
    HR(IDWriteGdiInterop_CreateFontFromLOGFONT(interop, &lf, &font));
    BOOL present;
    HR(IDWriteFont_HasCharacter(font, 0x4e00, &present));
    CHECK(present);
    IDWriteFontFallback* fallback;
    HR(IDWriteFactory2_GetSystemFontFallback(factory, &fallback));
    IDWriteFontFallback_Release(fallback);
    IDWriteFont_Release(font);
    IDWriteGdiInterop_Release(interop);
    IDWriteFontCollection_Release(fonts);
    IDWriteFactory2_Release(factory);
    out("dwrite ok\n");
    ExitProcess(0);
}
