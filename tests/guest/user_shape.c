#include "user_window.h"

#define API __declspec(dllimport)
API BOOL SetLayeredWindowAttributes(HANDLE, DWORD, unsigned char, DWORD);
API BOOL GetLayeredWindowAttributes(HANDLE, DWORD*, unsigned char*, DWORD*);
API long SetWindowLongW(HANDLE, int, long);
API HANDLE CreateRectRgn(int, int, int, int);
API int CombineRgn(HANDLE, HANDLE, HANDLE, int);
API int GetRgnBox(HANDLE, int*);
API BOOL PtInRegion(HANDLE, int, int);
API BOOL DeleteObject(HANDLE);
API int SetWindowRgn(HANDLE, HANDLE, BOOL);
API int GetWindowRgn(HANDLE, HANDLE);
API int GetWindowRgnBox(HANDLE, int*);
API BOOL MoveWindow(HANDLE, int, int, int, int, BOOL);
API BOOL UpdateLayeredWindow(HANDLE, HANDLE, const int*, const int*, HANDLE, const int*, DWORD, const DWORD*, DWORD);
API BOOL GetWindowRect(HANDLE, int*);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateDIBSection(HANDLE, const DWORD*, DWORD, DWORD**, HANDLE, DWORD);
API HANDLE SelectObject(HANDLE, HANDLE);
API BOOL DeleteDC(HANDLE);
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API DWORD GetPixel(HANDLE, int, int);

static void layered_image(HANDLE hwnd) {
    DWORD info[10] = {40, 4, (DWORD)-3, 0x200001}; // top-down 32-bit DIB
    DWORD* bits = 0;
    HANDLE src = CreateCompatibleDC(0);
    HANDLE bitmap = CreateDIBSection(src, info, 0, &bits, 0, 0);
    CHECK(src && bitmap && bits);
    HANDLE old = SelectObject(src, bitmap);
    bits[5] = 0x80604020; // premultiplied, offset (1,1)
    int dst[] = {32, 24}, size[] = {3, 2}, origin[] = {1, 1}, rect[4];
    DWORD blend = 0x01800000; // AC_SRC_ALPHA, half constant opacity
    CHECK(UpdateLayeredWindow(hwnd, 0, dst, size, src, origin, 0, &blend, 2));
    CHECK(GetWindowRect(hwnd, rect) && rect[0] == 32 && rect[1] == 24 && rect[2] == 35 && rect[3] == 26);
    // Moving without a source must retain the last image and size.
    dst[0] = 41;
    CHECK(UpdateLayeredWindow(hwnd, 0, dst, 0, 0, 0, 0, 0, 0));
    CHECK(GetWindowRect(hwnd, rect) && rect[0] == 41 && rect[2] == 44);
    HANDLE dc = GetDC(hwnd);
    CHECK(dc && GetPixel(dc, 0, 0) == 0x102030 && ReleaseDC(hwnd, dc));
    CHECK(SelectObject(src, old) == bitmap && DeleteObject(bitmap) && DeleteDC(src));
}

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    return message == WM_NCCREATE;
}

void mainCRTStartup(void) {
    const WORD* name = L"ShapeTest";
    register_class(name, proc);
    HANDLE hwnd = create_window(name, L"Shape", 0);
    DWORD key, flags;
    unsigned char alpha;
    CHECK(!SetLayeredWindowAttributes(hwnd, 0, 128, 2));
    SetWindowLongW(hwnd, -20, 0x80000);
    CHECK(!GetLayeredWindowAttributes(hwnd, &key, &alpha, &flags));
    CHECK(SetLayeredWindowAttributes(hwnd, 0x332211, 127, 3));
    CHECK(!SetLayeredWindowAttributes(hwnd, 0, 255, 4));
    CHECK(GetLayeredWindowAttributes(hwnd, &key, &alpha, &flags));
    CHECK(key == 0x332211 && alpha == 127 && flags == 3);
    CHECK(SetLayeredWindowAttributes(hwnd, 0, 0, 2));
    CHECK(GetLayeredWindowAttributes(hwnd, 0, &alpha, 0) && alpha == 0);
    CHECK(SetLayeredWindowAttributes(hwnd, 0x332211, 127, 2));
    CHECK(GetLayeredWindowAttributes(hwnd, 0, &alpha, &flags) && alpha == 127 && flags == 2);
    CHECK(SetLayeredWindowAttributes(hwnd, 0, 255, 2));
    CHECK(GetLayeredWindowAttributes(hwnd, 0, &alpha, &flags) && alpha == 255 && flags == 2);
    SetWindowLongW(hwnd, -20, 0);
    SetWindowLongW(hwnd, -20, 0x80000);
    CHECK(!GetLayeredWindowAttributes(hwnd, &key, &alpha, &flags));

    int box[4];
    HANDLE outer = CreateRectRgn(2, 3, 60, 40);
    HANDLE hole = CreateRectRgn(10, 10, 20, 20);
    HANDLE copy = CreateRectRgn(0, 0, 0, 0);
    CHECK(outer && hole && copy && !GetWindowRgn(hwnd, copy));
    CHECK(CombineRgn(outer, outer, hole, 4) == 3);
    CHECK(!SetWindowRgn((HANDLE)0x12345678, outer, 0));
    CHECK(GetRgnBox(outer, box) == 3);
    CHECK(SetWindowRgn(hwnd, outer, 1));
    // A moved window still returns the original window-local region. The
    // common controls reuse this result when showing a tooltip again.
    CHECK(MoveWindow(hwnd, 130, 85, 80, 60, 0));
    CHECK(GetWindowRgnBox(hwnd, box) == 3);
    CHECK(box[0] == 2 && box[1] == 3 && box[2] == 60 && box[3] == 40);
    CHECK(GetWindowRgn(hwnd, copy) == 3);
    CHECK(PtInRegion(copy, 2, 3) && !PtInRegion(copy, 10, 10));
    CHECK(PtInRegion(copy, 20, 10) && !PtInRegion(copy, 60, 10));
    HANDLE empty = CreateRectRgn(0, 0, 0, 0);
    CHECK(empty && SetWindowRgn(hwnd, empty, 0));
    CHECK(GetWindowRgn(hwnd, copy) == 1 && !PtInRegion(copy, 2, 3));
    CHECK(SetWindowRgn(hwnd, 0, 0) && !GetWindowRgn(hwnd, copy));
    CHECK(DeleteObject(hole) && DeleteObject(copy));
    layered_image(hwnd);
    CHECK(DestroyWindow(hwnd) && UnregisterClassW(name, instance));
    test_out("user_shape ok\n");
    ExitProcess(0);
}
