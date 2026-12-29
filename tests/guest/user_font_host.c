#include "user_window.h"

#define API __declspec(dllimport)
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateCompatibleBitmap(HANDLE,int,int);
API BOOL TextOutW(HANDLE,int,int,const WORD*,int);
API HANDLE CreateFontW(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,const WORD*);
API HANDLE SelectObject(HANDLE,HANDLE);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API DWORD GetFontData(HANDLE,DWORD,DWORD,void*,DWORD);
API DWORD GetGlyphIndicesW(HANDLE,const WORD*,int,WORD*,DWORD);
API DWORD GetGlyphOutlineW(HANDLE,DWORD,DWORD,int*,DWORD,void*,int*);

static void send(const void* data, DWORD size) {
    DWORD written;
    CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), data, size, &written, 0) && written == size);
}

static char command(void) {
    char op;
    DWORD count;
    CHECK(ReadFile(GetStdHandle((DWORD)-10), &op, 1, &count, 0) && count == 1);
    return op;
}

static DWORD hash(const BYTE* data, DWORD size) {
    DWORD value = 2166136261u;
    for (DWORD i = 0; i < size; ++i) value = (value ^ data[i]) * 16777619u;
    return value;
}

static void sample(HANDLE dc, BOOL fresh) {
    // Start with a table request, before any glyph lookup can refresh a stale face.
    BYTE head[54];
    DWORD size = fresh ? 32 : sizeof(head);
    CHECK(GetFontData(dc, fresh ? 0x7078616d : 0x64616568, 0, head, size) == size);
    WORD id;
    CHECK(GetGlyphIndicesW(dc, fresh ? L"Q" : L"W", 1, &id, 1) == 1 && id && id != 65535);
    static BYTE pixels[4096];
    int gm[5], matrix[4] = {65536, 0, 0, 65536};
    DWORD n = GetGlyphOutlineW(dc, id, 0x86, gm, sizeof(pixels), pixels, matrix);
    CHECK(n && n <= sizeof(pixels));
    DWORD ink = 0;
    for (DWORD i = 0; i < n; ++i) {
        CHECK(pixels[i] <= 64);
        ink += pixels[i];
    }
    CHECK(ink);
    DWORD result[] = {hash(head, size), hash(pixels, n), id, n, ink};
    send(result, sizeof(result));
}

static void cjk(HANDLE dc, BOOL bench) {
    HANDLE font = CreateFontW(bench ? -24 : -128,0,0,0,400,0,0,0,1,0,0,0,0,L"Microsoft YaHei UI");
    CHECK(font);
    HANDLE old = SelectObject(dc, font);
    CHECK(old);
    if (bench) {
        WORD text[256];
        for (int i = 0; i < 256; ++i) text[i] = 0x4e00 + i;
        HANDLE bitmap = CreateCompatibleBitmap(dc, 4096, 80);
        CHECK(bitmap);
        HANDLE prev = SelectObject(dc, bitmap);
        CHECK(prev);
        send("R", 1);
        CHECK(command() == 'T');
        CHECK(TextOutW(dc, 0, 0, text, 128));
        CHECK(TextOutW(dc, 0, 40, text + 128, 128));
        send("D", 1);
        CHECK(SelectObject(dc, prev) == bitmap && DeleteObject(bitmap));
    } else {
        static BYTE pixels[256 * 256];
        int gm[5], matrix[4] = {65536, 0, 0, 65536};
        DWORD bytes = 0, digest = 0;
        for (int i = 0; i < 1152; ++i) {
            DWORD n = GetGlyphOutlineW(dc, 0x4e00 + i, 6, gm, sizeof(pixels), pixels, matrix);
            CHECK(n && n <= sizeof(pixels));
            bytes += gm[0] * gm[1];  // Exclude GGO_GRAY8_BITMAP row padding.
            digest = digest * 16777619u ^ hash(pixels, n);
        }
        CHECK(bytes > 8 * 1024 * 1024);
        send(&digest, sizeof(digest));
    }
    CHECK(SelectObject(dc, old) == font && DeleteObject(font));
}

void mainCRTStartup(void) {
    send("R", 1);
    char face = command();
    CHECK(face == 'A' || face == 'B');
    HANDLE dc = CreateCompatibleDC(0);
    HANDLE font = CreateFontW(-32,0,0,0,400,0,0,0,1,0,0,0,0,
                              face == 'A' ? L"Arial" : L"Segoe UI");
    CHECK(dc && font);
    HANDLE old = SelectObject(dc, font);
    CHECK(old);
    sample(dc, 0);
    for (;;) {
        char op = command();
        if (op == 'X') break;
        if (op == 'C' || op == 'T') {
            cjk(dc, op == 'T');
            continue;
        }
        CHECK(op == 'W' || op == 'Q');
        sample(dc, op == 'Q');
    }
    CHECK(SelectObject(dc, old) == font && DeleteObject(font) && DeleteDC(dc));
    ExitProcess(0);
}
