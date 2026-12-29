#include "user_window.h"

#define API __declspec(dllimport)
API HANDLE CreateCompatibleDC(HANDLE);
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
        CHECK(op == 'W' || op == 'Q');
        sample(dc, op == 'Q');
    }
    CHECK(SelectObject(dc, old) == font && DeleteObject(font) && DeleteDC(dc));
    ExitProcess(0);
}
