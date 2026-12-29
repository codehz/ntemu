#include "user_window.h"

struct Font {
    int height, width, escapement, orientation, weight;
    BYTE italic, underline, strike, charset, precision, clip, quality, pitch;
    WORD face[32];
};
struct Metric {
    int height, ascent, descent, internal, external, average, maximum, weight, overhang, xdpi, ydpi;
    WORD first, last, replacement, space;
    BYTE italic, underline, strike, pitch, charset;
};
struct Size { int x, y; };
#define API __declspec(dllimport)
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateCompatibleBitmap(HANDLE, int, int);
API HANDLE GetStockObject(int);
API HANDLE SelectObject(HANDLE, HANDLE);
API HANDLE GetCurrentObject(HANDLE, DWORD);
API HANDLE CreateFontIndirectW(const struct Font*);
API int GetObjectW(HANDLE, int, void*);
API BOOL GetTextMetricsW(HANDLE, struct Metric*);
API BOOL GetTextExtentPoint32W(HANDLE, const WORD*, int, struct Size*);
API BOOL GetTextExtentExPointW(HANDLE, const WORD*, int, int, int*, int*, struct Size*);
API BOOL TextOutW(HANDLE, int, int, const WORD*, int);
API DWORD GetPixel(HANDLE, int, int);
API DWORD SetBkColor(HANDLE, DWORD);
API DWORD SetTextColor(HANDLE, DWORD);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);

static void width_info(HANDLE dc) {
    BOOL (*query)(HANDLE, int*) = GetProcAddress(GetModuleHandleA("win32u.dll"), "NtGdiGetCharWidthInfo");
    int info[4] = {1, 2, 3, 4};
    CHECK(query && !query(0, info) && !query(GetStockObject(17), info));
    CHECK(info[0] == 1 && info[1] == 2 && info[2] == 3);
    CHECK(!query(dc, 0) && !query(dc, (int*)1));
    // Win11: signed hhea bearings and the smallest nonzero hmtx advance.
    static const struct Font fonts[] = {
        {.height = -12, .face = L"Microsoft YaHei UI"},
        {.height = -24, .face = L"Segoe UI"},
        {.height = -32, .face = L"Microsoft YaHei UI"},
        {.height = 41, .face = L"Microsoft YaHei UI"},
        {.height = -16, .face = L"Consolas"},
        {.height = -32, .face = L"Arial"},
    };
    static const int expected[][3] = {{-2,-11,1}, {-14,-16,2}, {-5,-30,3}, {-5,-30,3}, {-7,-3,9}, {-21,-22,3}};
    for (unsigned i = 0; i < sizeof(fonts) / sizeof(fonts[0]); ++i) {
        HANDLE font = CreateFontIndirectW(&fonts[i]);
        HANDLE old = SelectObject(dc, font);
        CHECK(font && old && query(dc, info));
        CHECK(info[0] == expected[i][0] && info[1] == expected[i][1]);
        CHECK(info[2] == expected[i][2] && info[3] == 4);
        if (i == 2 || i == 3) {
            struct Metric m;
            CHECK(GetTextMetricsW(dc, &m) && m.height == 41 && m.average == 15);
        }
        CHECK(SelectObject(dc, old) == font && DeleteObject(font));
    }
}

static void device_cells(HANDLE dc) {
    // Win11 VDMX v1 and multi-ratio v0 fonts. A 24px em and its positive
    // cell height must select the same baseline and line spacing.
    static struct Font fonts[] = {{.face = L"Microsoft YaHei UI"}, {.face = L"Segoe UI"}, {.face = L"Arial"}};
    const int ascent[] = {25, 26, 21}, descent[] = {6, 6, 6};
    for (int i = 0; i < 3; ++i) {
        for (int positive = 0; positive < 2; ++positive) {
            fonts[i].height = positive ? ascent[i] + descent[i] : -24;
            HANDLE font = CreateFontIndirectW(&fonts[i]);
            CHECK(font);
            HANDLE old = SelectObject(dc, font);
            struct Metric m;
            struct Size size;
            CHECK(old && GetTextMetricsW(dc, &m));
            CHECK(m.ascent == ascent[i] && m.descent == descent[i]);
            CHECK(m.internal == m.height - 24 && m.external == (i == 2));
            CHECK(GetTextExtentPoint32W(dc, L"Ag", 2, &size) && size.y == m.height);
            CHECK(SelectObject(dc, old) == font && DeleteObject(font));
        }
    }
}

void mainCRTStartup(void) {
    HANDLE dc = CreateCompatibleDC(0);
    HANDLE gui = GetStockObject(17);
    CHECK(dc && gui);
    width_info(dc);
    device_cells(dc);
    HANDLE original = SelectObject(dc, gui);
    CHECK(original && GetCurrentObject(dc, 6) == gui);
    struct Font lf;
    CHECK(GetObjectW(gui, sizeof(lf), &lf) == sizeof(lf) && lf.face[0]);
    struct Metric small, large;
    struct Size before, after, ex;
    CHECK(GetTextMetricsW(dc, &small) && small.height > 0);
    CHECK(GetTextExtentPoint32W(dc, L"WWW", 3, &before));
    CHECK(before.x > 0 && before.y == small.height);
    lf.height = -32;
    lf.weight = 700;
    lf.underline = 1;
    HANDLE font = CreateFontIndirectW(&lf);
    CHECK(font && GetObjectW(font, 0, 0) == sizeof(lf));
    lf.height = 0;
    CHECK(GetObjectW(font, sizeof(lf), &lf) == sizeof(lf));
    CHECK(lf.height == -32 && lf.weight == 700 && lf.underline);
    CHECK(SelectObject(dc, font) == gui && GetCurrentObject(dc, 6) == font);
    CHECK(GetTextMetricsW(dc, &large) && large.height > small.height);
    CHECK(large.height == large.ascent + large.descent && large.weight == 700 && large.underline);
    CHECK(GetTextExtentPoint32W(dc, L"WWW", 3, &after));
    CHECK(after.y == large.height && after.x > before.x);
    int fit, dx[3];
    CHECK(GetTextExtentExPointW(dc, L"WWW", 3, after.x - 1, &fit, dx, &ex));
    CHECK(ex.x == after.x && ex.y == after.y && fit == 2 && dx[2] == after.x && dx[1] > dx[0]);
    HANDLE bitmap = CreateCompatibleBitmap(dc, after.x + 2, after.y + 2);
    HANDLE old = SelectObject(dc, bitmap);
    CHECK(bitmap && old);
    CHECK(SetBkColor(dc, 0x112233) != 0xffffffff && SetTextColor(dc, 0xffffff) != 0xffffffff);
    CHECK(TextOutW(dc, 1, 1, L"WWW", 3));
    CHECK(GetPixel(dc, after.x, after.y) == 0x112233);
    CHECK(GetPixel(dc, after.x + 1, after.y) == 0 && GetPixel(dc, after.x, after.y + 1) == 0);
    CHECK(GetPixel(dc, after.x / 2, large.ascent + 2) == 0xffffff);
    CHECK(SelectObject(dc, old) == bitmap && DeleteObject(bitmap));
    CHECK(SelectObject(dc, gui) == font && DeleteObject(font));
    CHECK(GetTextMetricsW(dc, &large) && large.height == small.height);
    CHECK(SelectObject(dc, original) == gui && DeleteDC(dc));
    test_out("user_font ok\n");
    ExitProcess(0);
}
