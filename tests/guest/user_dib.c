#include "user_window.h"

typedef struct {
    DWORD size;
    int width, height;
    WORD planes, bpp;
    DWORD compression, image_size;
    int xppm, yppm;
    DWORD used, important;
} Info;

typedef struct {
    int type, width, height, stride;
    WORD planes, bpp;
    void* bits;
} Bitmap;

typedef struct {
    Bitmap bitmap;
    Info info;
    DWORD masks[3];
    HANDLE section;
    DWORD offset;
} Dib;

_Static_assert(sizeof(Info) == 40 && sizeof(Bitmap) == 32 && sizeof(Dib) == 104, "x64 GDI layout");

#define API __declspec(dllimport)
API HANDLE CreateDIBSection(HANDLE, const Info*, unsigned, void**, HANDLE, DWORD);
API HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
API int SetDIBitsToDevice(HANDLE, int, int, DWORD, DWORD, int, int, unsigned, unsigned, const void*, const Info*, unsigned);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE SelectObject(HANDLE, HANDLE);
API HANDLE GetCurrentObject(HANDLE, DWORD);
API int GetObjectW(HANDLE, int, void*);
API BOOL BitBlt(HANDLE, int, int, int, int, HANDLE, int, int, DWORD);
API DWORD GetPixel(HANDLE, int, int);
API BOOL GdiFlush(void);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API HANDLE CreateFileMappingW(HANDLE, void*, DWORD, DWORD, DWORD, const WORD*);
API void* MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, ULONG_PTR);
API BOOL UnmapViewOfFile(const void*);

static void check_bitmap(const Bitmap* bm, void* bits) {
    CHECK(!bm->type && bm->width == 3 && bm->height == 2 && bm->stride == 12);
    CHECK(bm->planes == 1 && bm->bpp == 32 && bm->bits == bits);
}

static void check_object(HANDLE image, void* bits, HANDLE section, DWORD offset) {
    Bitmap bm;
    Dib dib;
    CHECK(GetObjectW(image, 0, 0) == sizeof(bm));
    CHECK(!GetObjectW(image, sizeof(bm) - 1, &bm));
    CHECK(GetObjectW(image, sizeof(bm), &bm) == sizeof(bm));
    check_bitmap(&bm, bits);
    CHECK(GetObjectW(image, sizeof(dib), &dib) == sizeof(dib));
    check_bitmap(&dib.bitmap, bits);
    CHECK(dib.info.size == sizeof(Info) && dib.info.width == 3 && dib.info.height == 2);
    CHECK(dib.info.planes == 1 && dib.info.bpp == 32 && !dib.info.compression);
    CHECK(dib.info.image_size == 24 && dib.section == section && dib.offset == offset);
}

// A vertical image-list strip and its monochrome mask must address the
// last row without truncating the height or the source/destination Y.
static void check_tall_strip(HANDLE src, HANDLE dst) {
    enum { rows = 192 * 256 };
    Info info = {sizeof(Info), 2, -rows, 1, 32, 0, 0, 0, 0, 0, 0};
    void* bits = 0;
    HANDLE strip = CreateDIBSection(src, &info, 0, &bits, 0, 0);
    HANDLE mask = CreateBitmap(2, rows, 1, 1, 0);
    CHECK(strip && bits && mask);
    HANDLE old_src = SelectObject(src, strip), old_dst = SelectObject(dst, mask);
    CHECK(old_src && old_dst && GdiFlush());
    ((DWORD*)bits)[2 * (rows - 1)] = 0xffffff;
    CHECK(BitBlt(dst, 0, rows - 1, 2, 1, src, 0, rows - 1, 0xcc0020));
    CHECK(GetPixel(dst, 0, rows - 1) == 0xffffff && GetPixel(dst, 1, rows - 1) == 0);
    CHECK(GetPixel(dst, 0, 0) == 0);
    DWORD row[] = {0x123456, 0xabcdef};
    CHECK(SetDIBitsToDevice(src, 0, 0, 2, 1, 0, rows - 1, rows - 1, 1, row, &info, 0) == 1);
    CHECK(GetPixel(src, 0, 0) == 0x563412 && GetPixel(src, 1, 0) == 0xefcdab);
    CHECK(SelectObject(src, old_src) == strip && SelectObject(dst, old_dst) == mask);
    CHECK(DeleteObject(strip) && DeleteObject(mask));
    info.height = (-2147483647 - 1);
    CHECK(!CreateDIBSection(src, &info, 0, &bits, 0, 0));
    CHECK(!CreateBitmap(16384, 4097, 1, 1, 0));
}

void mainCRTStartup(void) {
    HANDLE src = CreateCompatibleDC(0), dst = CreateCompatibleDC(0);
    CHECK(src && dst);
    check_tall_strip(src, dst);
    Info info = {sizeof(Info), 3, -2, 1, 32, 0, 0, 0, 0, 0, 0};
    void *a = 0, *b = 0;
    HANDLE top = CreateDIBSection(src, &info, 0, &a, 0, 0);
    CHECK(top && a);
    check_object(top, a, 0, 0);

    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, 4, 0, 4096, 0);
    CHECK(section);
    DWORD* view = MapViewOfFile(section, 2, 0, 0, 4096);
    CHECK(view);
    view[3] = view[10] = 0xdeadbeef;
    info.height = 2;
    HANDLE bottom = CreateDIBSection(0, &info, 0, &b, section, 16);
    CHECK(bottom && b);
    check_object(bottom, b, section, 16);

    HANDLE old_src = SelectObject(src, top), old_dst = SelectObject(dst, bottom);
    CHECK(old_src && old_dst && GetCurrentObject(src, 7) == top && GetCurrentObject(dst, 7) == bottom);
    CHECK(!SelectObject(dst, top) && GetCurrentObject(dst, 7) == bottom);
    CHECK(GdiFlush());
    DWORD *up = a, *down = b;
    up[0] = 0x123456;
    up[5] = 0xabcdef;
    CHECK(GetPixel(src, 0, 0) == 0x563412 && GetPixel(src, 2, 1) == 0xefcdab);
    CHECK(GetPixel(src, 3, 0) == 0xffffffff);
    CHECK(BitBlt(dst, 0, 0, 3, 2, src, 0, 0, 0xcc0020));
    CHECK(GdiFlush());
    CHECK((down[3] & 0xffffff) == 0x123456 && (down[2] & 0xffffff) == 0xabcdef);
    CHECK(view[7] == down[3] && view[6] == down[2]);
    CHECK(view[3] == 0xdeadbeef && view[10] == 0xdeadbeef);
    view[5] = 0x987654;
    CHECK(down[1] == 0x987654 && GetPixel(dst, 1, 1) == 0x547698);
    CHECK(BitBlt(src, 0, 0, 1, 1, dst, 1, 1, 0xcc0020));
    CHECK(GdiFlush() && (up[0] & 0xffffff) == 0x987654);

    CHECK(SelectObject(src, old_src) == top && SelectObject(dst, old_dst) == bottom);
    CHECK(DeleteObject(top) && DeleteObject(bottom));
    Bitmap bm;
    CHECK(!GetObjectW(bottom, sizeof(bm), &bm) && !DeleteObject(bottom));
    CHECK(view[5] == 0x987654);
    void* bad = view;
    CHECK(!CreateDIBSection(0, &info, 0, &bad, section, 2) && !bad);
    CHECK(!CreateDIBSection(0, &info, 0, &bad, section, 4092));
    info.width = 0;
    CHECK(!CreateDIBSection(0, &info, 0, &bad, 0, 0));
    info.width = 3;
    info.height = 0;
    CHECK(!CreateDIBSection(0, &info, 0, &bad, 0, 0));
    CHECK(UnmapViewOfFile(view) && CloseHandle(section));
    CHECK(DeleteDC(src) && DeleteDC(dst));
    test_out("user_dib ok\n");
    ExitProcess(0);
}
