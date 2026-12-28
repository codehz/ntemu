#include "user_window.h"

typedef struct {
    DWORD size;
    int width, height;
    WORD planes, bpp;
    DWORD compression, image_size;
    int xppm, yppm;
    DWORD used, important;
} Info;
typedef struct { int x, y; WORD red, green, blue, alpha; } Vertex;
typedef struct { DWORD first, last; } Mesh;

#define API __declspec(dllimport)
API BOOL GdiGradientFill(HANDLE, Vertex*, DWORD, Mesh*, DWORD, DWORD);
API HANDLE CreateDIBSection(HANDLE, const Info*, unsigned, void**, HANDLE, DWORD);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE SelectObject(HANDLE, HANDLE);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API BOOL GdiFlush(void);

void mainCRTStartup(void) {
    HANDLE dc = CreateCompatibleDC(0);
    Info info = {sizeof(Info), 6, -4, 1, 32, 0, 0, 0, 0, 0, 0};
    void *bits = 0;
    HANDLE bitmap = CreateDIBSection(dc, &info, 0, &bits, 0, 0);
    CHECK(dc && bitmap && bits);
    HANDLE old = SelectObject(dc, bitmap);
    CHECK(old && GdiFlush());
    DWORD *pixels = bits;
    for (int i = 0; i < 24; ++i) pixels[i] = 0xdeadbeef;
    Vertex v[] = {{1,1,0xff,0xffff,0x1234,0xffff}, {4,3,0xffff,0,0xabcd,0},
                  {-2,0,0,0,0,0}, {2,1,0xc000,0x8000,0x4000,0}};
    Mesh mesh[] = {{1,0}, {2,3}};
    CHECK(GdiGradientFill(dc,v,4,mesh,2,0) && GdiFlush());
    CHECK(pixels[0] == 0x604020 && pixels[1] == 0x906030 && pixels[2] == 0xdeadbeef);
    for (int i = 6; i <= 12; i += 6) {
        CHECK(pixels[i] == 0xdeadbeef && pixels[i+4] == 0xdeadbeef);
        CHECK(pixels[i+1] == 0xff00ff12 && pixels[i+2] == 0xaa55aa45 && pixels[i+3] == 0x55aa5578);
    }
    CHECK(pixels[19] == 0xdeadbeef);
    CHECK(GdiGradientFill(dc,v,4,mesh,1,1) && GdiFlush());
    CHECK(pixels[7] == 0xff00ff12 && pixels[9] == pixels[7]);
    CHECK(pixels[13] == 0x7f807f5f && pixels[15] == pixels[13]);
    mesh[0].last = 4;
    CHECK(!GdiGradientFill(dc,v,4,mesh,1,0));
    CHECK(SelectObject(dc,old) == bitmap && DeleteObject(bitmap) && DeleteDC(dc));
    test_out("user_gradient ok\n");
    ExitProcess(0);
}
