#include "user_window.h"

typedef struct {
    DWORD size;
    int width, height;
    WORD planes, bpp;
    DWORD compression, image_size;
    int xppm, yppm;
    DWORD used, important;
} Info;

#define API __declspec(dllimport)
#define COPY 0xcc0020
#define BLIT_ARGS HANDLE, int, int, int, int, HANDLE, int, int, int, int, DWORD
API BOOL StretchBlt(BLIT_ARGS);
API BOOL BitBlt(HANDLE, int, int, int, int, HANDLE, int, int, DWORD);
API DWORD SetBkColor(HANDLE, DWORD);
API DWORD GetPixel(HANDLE, int, int);
API HANDLE CreateRectRgn(int,int,int,int);
API int CombineRgn(HANDLE,HANDLE,HANDLE,int);
API int SelectClipRgn(HANDLE,HANDLE);
API BOOL PatBlt(HANDLE, int, int, int, int, DWORD);
API BOOL SetBrushOrgEx(HANDLE, int, int, int*);
API HANDLE CreatePatternBrush(HANDLE);
API BOOL MaskBlt(HANDLE, int, int, int, int, HANDLE, int, int, HANDLE, int, int, DWORD);
API HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
API BOOL GdiAlphaBlend(BLIT_ARGS);
API BOOL GdiTransparentBlt(BLIT_ARGS);
API HANDLE CreateDIBSection(HANDLE, const Info*, unsigned, void**, HANDLE, DWORD);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE SelectObject(HANDLE, HANDLE);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API BOOL GdiFlush(void);
API int StretchDIBits(HANDLE, int, int, int, int, int, int, int, int, const void*, const Info*, unsigned, DWORD);
API int SetDIBitsToDevice(HANDLE, int, int, DWORD, DWORD, int, int, unsigned, unsigned, const void*, const Info*, unsigned);
API int GetDIBits(HANDLE, HANDLE, unsigned, unsigned, void*, Info*, unsigned);

void mainCRTStartup(void) {
    HANDLE src = CreateCompatibleDC(0), dst = CreateCompatibleDC(0);
    Info info = {sizeof(Info), 4, -2, 1, 32, 0, 0, 0, 0, 0, 0};
    void *a = 0, *b = 0;
    HANDLE top = CreateDIBSection(src, &info, 0, &a, 0, 0);
    info.height = 2;
    HANDLE bottom = CreateDIBSection(dst, &info, 0, &b, 0, 0);
    CHECK(src && dst && top && bottom && a && b);
    HANDLE old_src = SelectObject(src, top), old_dst = SelectObject(dst, bottom);
    CHECK(old_src && old_dst && GdiFlush());
    DWORD *s = a, *d = b;
    s[0] = 0x80123456;
    s[1] = 0xff345678;
    s[4] = 0x112233;
    s[5] = 0xaabbcc;
    WORD bits = 0x40;
    HANDLE mask = CreateBitmap(3, 1, 1, 1, &bits);
    CHECK(mask && MaskBlt(dst, 0, 0, 2, 1, src, 0, 0, mask, 1, 0, 0xaacc0020));
    CHECK(GdiFlush() && d[4] == s[0] && !d[5]);
    CHECK(MaskBlt(dst, 0, 0, 2, 1, src, 0, 0, mask, 1, 0, 0xccaa0029));
    CHECK(GdiFlush() && d[4] == s[0] && d[5] == s[1]);
    CHECK(!MaskBlt(dst, 0, 0, 2, 1, src, 0, 0, mask, 2, 0, 0xaacc0020));
    // A bottom-up DIB brush is a snapshot, not a live view of the destination.
    HANDLE tile = CreatePatternBrush(bottom);
    HANDLE old_brush = SelectObject(dst, tile);
    int origin[2];
    CHECK(tile && old_brush && SetBrushOrgEx(dst, 1, 0, origin));
    CHECK(!origin[0] && !origin[1]);
    CHECK(PatBlt(dst, 0, 0, 3, 1, 0xf00021) && GdiFlush());
    CHECK(!d[4] && d[5] == s[0] && d[6] == s[1]);
    CHECK(BitBlt(dst, 1, 0, 2, 1, src, 0, 0, 0xc000ca) && GdiFlush()); // MERGECOPY
    CHECK(d[5] == s[0] && d[6] == s[1]);
    CHECK(MaskBlt(dst, 0, 0, 2, 1, src, 0, 0, mask, 1, 0, 0xf0660046) && GdiFlush());
    CHECK(d[4] == s[0] && d[5] == s[0]);
    CHECK(BitBlt(dst, 1, 0, 2, 1, dst, 0, 0, 0x660046) && GdiFlush());
    CHECK(!d[5] && d[6] == (s[0] ^ s[1]));
    CHECK(SelectObject(dst, old_brush) == tile && DeleteObject(tile));
    // Only the keyed background becomes white, even for nonzero RGB and alpha.
    HANDLE mask_dc = CreateCompatibleDC(0);
    HANDLE old_mask = SelectObject(mask_dc, mask);
    DWORD bg = SetBkColor(src, 0x563412);
    CHECK(old_mask && BitBlt(mask_dc, 0, 0, 2, 1, src, 0, 0, COPY));
    CHECK(GetPixel(mask_dc, 0, 0) == 0xffffff && GetPixel(mask_dc, 1, 0) == 0);
    CHECK(SetBkColor(src, bg) == 0x563412);
    CHECK(SelectObject(mask_dc, old_mask) == mask && DeleteDC(mask_dc));
    CHECK(DeleteObject(mask));
    CHECK(StretchBlt(dst, -1, 0, 4, 2, src, 0, 0, 2, 2, COPY));
    CHECK(GdiFlush() && d[4] == s[0] && d[5] == s[1] && d[6] == s[1] && !d[7]);
    CHECK(d[0] == s[4] && d[1] == s[5]);
    CHECK(StretchBlt(dst, 1, 1, 3, 1, dst, 0, 1, 3, 1, COPY));
    CHECK(GdiFlush() && d[1] == s[4] && d[2] == s[5]);
    CHECK(GdiTransparentBlt(dst, 0, 1, 4, 1, src, 0, 0, 2, 1, 0x563412));
    CHECK(GdiFlush() && d[0] == s[4] && d[1] == s[4] && d[2] == 0x345678 && d[3] == d[2]);
    CHECK(!GdiTransparentBlt(dst, 0, 0, -1, 1, src, 0, 0, 1, 1, 0));

    // Source-over, first premultiplied then constant alpha only.
    s[0] = 0x80800000;
    d[4] = d[5] = 0xff0000ff;
    CHECK(GdiAlphaBlend(dst, 0, 0, 1, 1, src, 0, 0, 1, 1, 0x01ff0000));
    CHECK(GdiFlush() && d[4] == 0xff80007f);
    d[4] = 0xff0000ff;
    CHECK(GdiAlphaBlend(dst, 0, 0, 1, 1, src, 0, 0, 1, 1, 0x01ff8000));
    CHECK(GdiFlush() && d[4] == 0xff80007f);
    s[0] = 0x00ff0000;
    CHECK(GdiAlphaBlend(dst, 1, 0, 1, 1, src, 0, 0, 1, 1, 0x00800000));
    CHECK(GdiFlush() && d[5] == 0x7f80007f);
    CHECK(!GdiAlphaBlend(dst, 0, 0, 1, 1, src, 0, 0, 1, 1, 0x00ff0001));
    CHECK(!GdiAlphaBlend(dst, 0, 0, 2, 1, dst, 1, 0, 2, 1, 0x00ff0000));
    CHECK(!GdiAlphaBlend(dst, 0, 0, 1, 1, src, 3, 0, 2, 1, 0x00ff0000));
    // Disjoint spans in a self-blit with a negative destination stride.
    HANDLE left = CreateRectRgn(1,0,2,2), right = CreateRectRgn(3,0,4,2);
    CHECK(left && right && CombineRgn(left,left,right,2) == 3);
    CHECK(SelectClipRgn(dst,left) == 3);
    for (int i = 0; i < 8; ++i) d[i] = i+1;
    CHECK(BitBlt(dst,1,0,3,2,dst,0,0,COPY) && GdiFlush());
    CHECK(d[1] == 1 && d[2] == 3 && d[3] == 3 && d[5] == 5 && d[6] == 7 && d[7] == 7);
    CHECK(BitBlt(dst,1,0,3,2,dst,0,0,0x660046) && GdiFlush());
    CHECK(!d[1] && !d[3] && !d[5] && !d[7] && d[2] == 3 && d[6] == 7);
    CHECK(SelectClipRgn(dst,0) == 2 && DeleteObject(left) && DeleteObject(right));
    s[0] = 10; s[1] = 20; s[2] = 30;
    CHECK(StretchBlt(dst,0,0,2,1,src,0,0,3,1,COPY) && GdiFlush());
    CHECK(d[4] == 10 && d[5] == 30);
    CHECK(StretchBlt(dst,3,0,-4,1,src,0,0,2,1,COPY) && GdiFlush());
    CHECK(d[4] == 20 && d[5] == 20 && d[6] == 10 && d[7] == 10);

    // Odd-width packed rows, high nibble first, RGBQUAD padding is not alpha.
    struct { Info header; DWORD palette[3]; } indexed = {
        {sizeof(Info), 3, 2, 1, 4, 0, 0, 0, 0, 3, 0}, {0, 0xff112233, 0x445566}};
    DWORD packed[] = {0x1021, 0x2012};
    CHECK(SetDIBitsToDevice(dst, 0, 0, 3, 2, 0, 0, 0, 2, packed, &indexed.header, 0) == 2);
    CHECK(GdiFlush() && d[0] == 0x445566 && d[1] == 0x112233 && d[2] == 0x112233);
    indexed.header.bpp = 8;
    indexed.header.height = -1;
    DWORD indices = 0x020001;
    CHECK(StretchDIBits(dst, 0, 0, 3, 1, 0, 0, 3, 1, &indices, &indexed.header, 0, COPY) == 1);
    CHECK(GdiFlush() && d[4] == 0x112233 && !d[5] && d[6] == 0x445566);
    indexed.header.bpp = 1;
    indexed.header.used = 2;
    indexed.palette[0] = 0x123456;
    DWORD mono = 0x40;
    CHECK(StretchDIBits(dst, 0, 0, 3, 1, 0, 0, 3, 1, &mono, &indexed.header, 0, COPY) == 1);
    CHECK(GdiFlush() && d[4] == 0x123456 && d[5] == 0x112233 && d[6] == d[4]);
    struct { Info header; DWORD masks[3]; } rgb = {
        {sizeof(Info), 3, -1, 1, 16, 3, 0, 0, 0, 0, 0}, {0xf800,0x7e0,31}};
    WORD channels[] = {0xf800,0x7e0,31,0xffff};
    CHECK(StretchDIBits(dst, 0, 0, 3, 1, 0, 0, 3, 1, channels, &rgb.header, 0, COPY) == 1);
    CHECK(GdiFlush() && d[4] == 0xff0000 && d[5] == 0xff00 && d[6] == 0xff);
    rgb.header.compression = 0;
    channels[0] = 0xfc00;
    channels[1] = 0x3e0;
    CHECK(StretchDIBits(dst, 0, 0, 3, 1, 0, 0, 3, 1, channels, &rgb.header, 0, COPY) == 1);
    CHECK(GdiFlush() && d[4] == 0xff0000 && d[5] == 0xff00 && d[6] == 0xff);

    // A three-byte scan padded to four; the padding is not alpha.
    DWORD rows[] = {0xaabbccdd, 0xee123456};
    info.width = 1;
    info.bpp = 24;
    CHECK(StretchDIBits(dst, 0, 0, 4, 2, 0, 0, 1, 2, rows, &info, 0, COPY) == 2);
    CHECK(GdiFlush() && d[0] == 0xbbccdd && d[7] == 0x123456);
    info.height = -2;
    CHECK(SetDIBitsToDevice(dst, 0, 0, 1, 2, 0, 0, 0, 2, rows, &info, 0) == 2);
    CHECK(GdiFlush() && d[4] == 0xbbccdd && d[0] == 0x123456);
    CHECK(SelectObject(dst, old_dst) == bottom);
    Info query = {sizeof(Info), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    CHECK(GetDIBits(dst, bottom, 0, 0, 0, &query, 0));
    CHECK(query.width == 4 && query.height == 2 && query.bpp == 32 && query.image_size == 32);
    DWORD output[8];
    query.height = -2;
    CHECK(GetDIBits(dst, bottom, 0, 2, output, &query, 0) == 2);
    CHECK(output[0] == 0xbbccdd && output[4] == 0x123456 && output[7] == 0xbbccdd);
    query.bpp = 16;
    WORD compact[8];
    CHECK(GetDIBits(dst, bottom, 0, 2, compact, &query, 0) == 2);
    CHECK(compact[0] == ((23<<10)|(25<<5)|27) && compact[4] == ((2<<10)|(6<<5)|10));
    static struct { Info header; DWORD colors[256]; } reduced = {{sizeof(Info),4,-2,1,8}};
    unsigned char pixels[8];
    CHECK(GetDIBits(dst, bottom, 0, 2, pixels, &reduced.header, 0) == 2);
    CHECK(reduced.colors[pixels[0]] == 0xb6daff && reduced.colors[pixels[4]] == 0x242455);
    CHECK(SelectObject(src, old_src) == top);
    CHECK(DeleteObject(top) && DeleteObject(bottom));
    CHECK(DeleteDC(src) && DeleteDC(dst));
    test_out("user_blit ok\n");
    ExitProcess(0);
}
