#include "user_window.h"

struct Font {
    int height, width, escapement, orientation, weight;
    BYTE italic, underline, strike, charset, precision, clip, quality, pitch;
    WORD face[32];
};
struct EnumFont { struct Font font; WORD full[64], style[32], script[32]; };
struct Metric {
    int height, ascent, descent, internal, external, average, maximum, weight, overhang, xdpi, ydpi;
    WORD first, last, replacement, space;
    BYTE italic, underline, strike, pitch, charset;
    DWORD flags, em, cell, avg, unicode[4], codepages[2];
};
typedef int (__stdcall *Callback)(const struct EnumFont*, const struct Metric*, DWORD, LONG_PTR);
__declspec(dllimport) HANDLE CreateCompatibleDC(HANDLE);
__declspec(dllimport) BOOL DeleteDC(HANDLE);
__declspec(dllimport) int EnumFontFamiliesExW(HANDLE, const struct Font*, Callback, LONG_PTR, DWORD);
__declspec(dllimport) HANDLE GetStockObject(int);
__declspec(dllimport) HANDLE SelectObject(HANDLE, HANDLE);
__declspec(dllimport) int GetTextFaceW(HANDLE, int, WORD*);

static int calls, regular, bold;
static int __stdcall collect(const struct EnumFont* e, const struct Metric* m, DWORD type, LONG_PTR data) {
    CHECK(data == (LONG_PTR)&calls);
    CHECK(type & 4);
    CHECK(e->full[0] && e->style[0] && e->script[0]);
    for (int i = 0; i < 9; i++) CHECK(e->font.face[i] == L"Segoe UI"[i]);
    CHECK(!e->font.charset && !m->charset && (m->codepages[0] & 1));
    CHECK(m->height == m->ascent + m->descent && m->ascent > 0 && m->em > 0);
    if (m->weight == 400 && !m->italic && m->ydpi == 96) {
        CHECK(m->ascent == 17 && m->descent == 4 && m->internal == 5);
        CHECK(e->font.height == m->height);
    }
    CHECK(m->weight == e->font.weight);
    regular |= m->weight == 400;
    bold |= m->weight == 700;
    calls++;
    return 17;
}

static int __stdcall stop(const struct EnumFont* e, const struct Metric* m, DWORD type, LONG_PTR data) {
    CHECK(e->font.face[0] && m->height > 0 && type && data == 42);
    calls++;
    return 0;
}

static int __stdcall fixed_face(const struct EnumFont* e, const struct Metric* m, DWORD type, LONG_PTR data) {
    CHECK(type == 4 && (e->font.pitch & 0xf1) == 0x31 && !(m->pitch & 1));
    CHECK(m->charset == data && e->font.charset == data);
    ++calls;
    return 1;
}

void mainCRTStartup(void) {
    HANDLE dc = CreateCompatibleDC(0);
    CHECK(dc);
    struct Font query = {.face = L"sEgOe Ui"};
    CHECK(EnumFontFamiliesExW(dc, &query, collect, (LONG_PTR)&calls, 0) == 17);
    CHECK(regular && bold);
    calls = 0;
    query.face[0] = '#';
    EnumFontFamiliesExW(dc, &query, stop, 42, 0);
    CHECK(!calls);
    query.face[0] = 0;
    query.charset = 1;
    CHECK(!EnumFontFamiliesExW(dc, &query, stop, 42, 0) && calls == 1);
    for (int id = 10; id <= 11; ++id) {
        CHECK(SelectObject(dc, GetStockObject(id)));
        query.charset = id == 10 ? 134 : 0;
        CHECK(GetTextFaceW(dc, 32, query.face));
        calls = 0;
        EnumFontFamiliesExW(dc, &query, fixed_face, query.charset, 0);
        CHECK(calls);
    }
    CHECK(DeleteDC(dc));
    test_out("user_enumfont ok\n");
    ExitProcess(0);
}
