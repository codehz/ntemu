#include "user_window.h"

#define API __declspec(dllimport)
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateCompatibleBitmap(HANDLE, int, int);
API HANDLE CreateSolidBrush(DWORD);
API HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
API HANDLE CreatePatternBrush(HANDLE);
API HANDLE CreatePen(int, int, DWORD);
API HANDLE SelectObject(HANDLE, HANDLE);
API HANDLE GetStockObject(int);
API HANDLE GetCurrentObject(HANDLE, DWORD);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API BOOL Rectangle(HANDLE, int, int, int, int);
API BOOL Ellipse(HANDLE, int, int, int, int);
API BOOL MoveToEx(HANDLE, int, int, void*);
API BOOL LineTo(HANDLE, int, int);
API DWORD GetPixel(HANDLE, int, int);
API DWORD GetNearestColor(HANDLE, DWORD);
API DWORD SetPixel(HANDLE, int, int, DWORD);
API DWORD SetDCBrushColor(HANDLE, DWORD);
API DWORD SetTextColor(HANDLE, DWORD);
API DWORD SetBkColor(HANDLE, DWORD);
API int SetBkMode(HANDLE, int);
API BOOL TextOutW(HANDLE, int, int, const WORD*, int);
API BOOL BitBlt(HANDLE, int, int, int, int, HANDLE, int, int, DWORD);
API BOOL PatBlt(HANDLE, int, int, int, int, DWORD);
API int FillRect(HANDLE, const int*, HANDLE);
API LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API DWORD GetSysColor(int);
API BOOL GetWindowRect(HANDLE, int*);
API HANDLE CreateRectRgn(int, int, int, int);
API int CombineRgn(HANDLE, HANDLE, HANDLE, int);
API HANDLE GetDCEx(HANDLE, HANDLE, DWORD);
API BOOL PtVisible(HANDLE, int, int);
API int GetClipRgn(HANDLE, HANDLE);
API int SelectClipRgn(HANDLE, HANDLE);
API int IntersectClipRect(HANDLE, int, int, int, int);
API int SaveDC(HANDLE);
API BOOL RestoreDC(HANDLE, int);

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    return message == WM_NCCREATE;
}

static void clipped_edge(const WORD* name, const WORD* edge) {
    HANDLE root = CreateWindowExW(0, name, L"", WS_POPUP, -80, -60, 80, 60, 0, 0, instance, 0);
    CHECK(root);
    HANDLE parent = CreateWindowExW(0, name, L"", WS_CHILD, 11, 13, 48, 36, root, 0, instance, 0);
    CHECK(parent);
    HANDLE child = CreateWindowExW(0x200, edge, L"", WS_CHILD, 3, 7, 20, 16, parent, 0, instance, 0);
    int rect[4];
    CHECK(child && GetWindowRect(child, rect));
    int x = rect[0], y = rect[1];
    CHECK(x < 0 && y < 0);
    HANDLE dc = GetDC(parent);
    DWORD mark = 0x135724;
    CHECK(dc && SetPixel(dc, 3, 10, mark) == mark && SetPixel(dc, 3, 12, mark) == mark);
    CHECK(SetPixel(dc, 3, 14, mark) == mark && SetPixel(dc, 4, 10, mark) == mark);
    CHECK(SetPixel(dc, 22, 10, mark) == mark && SetPixel(dc, 5, 10, mark) == mark);

    // A client-only region and a valid empty HRGN both exclude the edge.
    HANDLE region = CreateRectRgn(x + 2, y + 2, x + 18, y + 14);
    CHECK(region && !SendMessageW(child, 0x85, (ULONG_PTR)region, 0));
    CHECK(GetPixel(dc, 3, 10) == mark && GetPixel(dc, 22, 10) == mark && GetPixel(dc, 5, 10) == mark);
    CHECK(DeleteObject(region));
    region = CreateRectRgn(0, 0, 0, 0);
    CHECK(region && !SendMessageW(child, 0x85, (ULONG_PTR)region, 0));
    CHECK(GetPixel(dc, 3, 10) == mark && GetPixel(dc, 22, 10) == mark);
    CHECK(DeleteObject(region));

    // Two runs on the outer left edge, not their bounding rectangle.
    region = CreateRectRgn(x, y + 3, x + 1, y + 5);
    HANDLE lower = CreateRectRgn(x, y + 7, x + 1, y + 9);
    CHECK(region && lower && CombineRgn(region, region, lower, 2) == 3);
    CHECK(!SendMessageW(child, 0x85, (ULONG_PTR)region, 0));
    CHECK(GetPixel(dc, 3, 10) == GetSysColor(16) && GetPixel(dc, 3, 14) == GetSysColor(16));
    CHECK(GetPixel(dc, 3, 12) == mark && GetPixel(dc, 4, 10) == mark);
    CHECK(GetPixel(dc, 22, 10) == mark && GetPixel(dc, 5, 10) == mark);
    // COMCTL32 borrows the WM_NCPAINT region until after ReleaseDC.
    HANDLE clipped = GetDCEx(child, region, 0x50481);
    CHECK(clipped && !GetClipRgn(clipped, lower) && SaveDC(clipped));
    CHECK(IntersectClipRect(clipped, 0, 0, 20, 5) == 2 && !PtVisible(clipped, 0, 7));
    CHECK(SelectClipRgn(clipped, 0) == 3 && PtVisible(clipped, 0, 7));
    CHECK(RestoreDC(clipped, -1) && !PtVisible(clipped, 0, 5));
    CHECK(PatBlt(clipped, 0, 0, 20, 16, 0x42));
    CHECK(!GetPixel(dc, 3, 10) && !GetPixel(dc, 3, 14) && GetPixel(dc, 3, 12) == mark);
    CHECK(ReleaseDC(child, clipped));
    CHECK(DeleteObject(lower) && DeleteObject(region));
    HANDLE hole = CreateRectRgn(x + 3, y + 3, x + 5, y + 5);
    clipped = GetDCEx(child, hole, 0x42); // DCX_CACHE | DCX_EXCLUDERGN, client origin (+2,+2)
    CHECK(clipped && PtVisible(clipped, 0, 0) && !PtVisible(clipped, 1, 1) && PtVisible(clipped, 3, 3));
    CHECK(ReleaseDC(child, clipped) && !DeleteObject(hole));
    CHECK(!GetDCEx(child, hole, 0x82));
    HANDLE empty = CreateRectRgn(0, 0, 0, 0);
    clipped = GetDCEx(child, empty, 0x82);
    CHECK(clipped && !PtVisible(clipped, 0, 0) && ReleaseDC(child, clipped));
    CHECK(ReleaseDC(parent, dc) && DestroyWindow(root));
}

void mainCRTStartup(void) {
    const WORD* name = L"GdiTest";
    register_class(name, proc);
    HANDLE hwnd = create_window(name, L"GDI", 0);
    HANDLE dc = GetDC(hwnd);
    CHECK(dc);
    HANDLE mem = CreateCompatibleDC(dc);
    HANDLE image = CreateCompatibleBitmap(dc, 32, 32);
    CHECK(mem && image);
    HANDLE old_image = SelectObject(mem, image);
    CHECK(old_image && GetCurrentObject(mem, 7) == image);
    CHECK(GetNearestColor(0, 0xffffff) == 0xffffffff);
    CHECK(GetNearestColor(mem, 0xffffff) == 0xffffff);
    HANDLE brush = CreateSolidBrush(GetNearestColor(mem, 0x123456));
    HANDLE pen = CreatePen(0, 1, 0x00ff00);
    CHECK(brush && pen);
    HANDLE old_brush = SelectObject(mem, brush);
    HANDLE old_pen = SelectObject(mem, pen);
    CHECK(old_brush && old_pen && GetCurrentObject(mem, 2) == brush);
    CHECK(Rectangle(mem, 1, 1, 31, 31));
    CHECK(GetPixel(mem, 1, 10) == 0x00ff00 && GetPixel(mem, 2, 10) == 0x123456);
    CHECK(MoveToEx(mem, 2, 5, 0) && LineTo(mem, 20, 5));
    CHECK(GetPixel(mem, 2, 5) == 0x00ff00 && GetPixel(mem, 20, 5) == 0x123456);
    CHECK(MoveToEx(mem, 10, 26, 0) && LineTo(mem, 14, 28));
    CHECK(GetPixel(mem, 11, 26) == 0x00ff00 && GetPixel(mem, 11, 27) == 0x123456);
    CHECK(GetPixel(mem, 13, 27) == 0x00ff00 && GetPixel(mem, 14, 28) == 0x123456);
    CHECK(SelectObject(mem, GetStockObject(18)) == brush);
    CHECK(SetDCBrushColor(mem, 0xaabbcc) != 0xffffffff);
    CHECK(Ellipse(mem, 8, 8, 24, 24));
    CHECK(GetPixel(mem, 16, 16) == 0xaabbcc && GetPixel(mem, 8, 8) == 0x123456);
    CHECK(PatBlt(mem, 2, 2, 4, 2, 0xf00021));
    CHECK(BitBlt(dc, 10, 10, 32, 32, mem, 0, 0, 0xcc0020));
    CHECK(GetPixel(dc, 12, 12) == 0xaabbcc && GetPixel(dc, 20, 15) == 0x00ff00);
    WORD stripes[] = {0x80, 0x40};
    HANDLE mask = CreateBitmap(2, 2, 1, 1, stripes);
    HANDLE pattern = CreatePatternBrush(mask);
    CHECK(mask && pattern && DeleteObject(mask));
    HANDLE previous = SelectObject(dc, pattern);
    CHECK(previous && PatBlt(dc, 12, 12, 4, 2, 0x5a0049));
    CHECK(GetPixel(dc, 12, 12) == 0x554433 && GetPixel(dc, 13, 12) == 0xaabbcc);
    CHECK(GetPixel(dc, 14, 13) == 0xaabbcc && GetPixel(dc, 15, 13) == 0x554433);
    CHECK(PatBlt(dc, 12, 12, 4, 2, 0x5a0049) && GetPixel(dc, 12, 12) == 0xaabbcc);
    CHECK(SelectObject(dc, previous) == pattern && DeleteObject(pattern));
    int rect[] = {2, 2, 6, 6};
    CHECK(FillRect(dc, rect, brush) && GetPixel(dc, 3, 4) == 0x123456);
    CHECK(SetTextColor(dc, 0x0000ff) != 0xffffffff);
    CHECK(SetBkColor(dc, 0xff0000) != 0xffffffff);
    CHECK(SetBkMode(dc, 2));
    CHECK(TextOutW(dc, 42, 6, L"Hi", 2));
    int ink = 0, paper = 0;
    for (int y = 6; y < 24; ++y) {
        for (int x = 42; x < 58; ++x) {
            DWORD color = GetPixel(dc, x, y);
            if (color == 0xff0000) ++paper;
            if ((color & 255) > (color >> 16)) ++ink;
        }
    }
    CHECK(ink && paper);
    HANDLE child = CreateWindowExW(0, name, L"Child", WS_CHILD, 3, 7, 8, 8, hwnd, 0, instance, 0);
    HANDLE sub = GetDC(child);
    CHECK(child && sub && SetPixel(sub, 2, 1, 0x332211) == 0x332211);
    CHECK(GetPixel(dc, 5, 8) == 0x332211 && GetPixel(sub, 8, 0) == 0xffffffff);
    CHECK(ReleaseDC(child, sub) && DestroyWindow(child));
    WNDCLASSEXW edge = {.cbSize = sizeof(edge), .lpfnWndProc = DefWindowProcW, .hInstance = instance,
                        .hbrBackground = (HANDLE)16, .lpszClassName = L"ClientEdge"};
    CHECK(RegisterClassExW(&edge));
    child = CreateWindowExW(0x200, edge.lpszClassName, L"", WS_CHILD, 3, 7, 20, 16, hwnd, 0, instance, 0);
    sub = GetDC(child);
    CHECK(child && sub && SendMessageW(child, 0x14, (ULONG_PTR)sub, 0));
    CHECK(GetPixel(dc, 5, 9) == GetSysColor(15));
    CHECK(SetPixel(sub, 0, 0, 0x332211) == 0x332211);
    SendMessageW(child, 0x85, 1, 0);
    CHECK(GetPixel(dc, 3, 12) == GetSysColor(16) && GetPixel(dc, 4, 12) == GetSysColor(21));
    CHECK(GetPixel(dc, 22, 12) == GetSysColor(20) && GetPixel(dc, 21, 12) == GetSysColor(15));
    CHECK(GetPixel(dc, 5, 9) == 0x332211);
    CHECK(ReleaseDC(child, sub) && DestroyWindow(child));
    clipped_edge(name, edge.lpszClassName);
    CHECK(UnregisterClassW(edge.lpszClassName, instance));
    CHECK(SelectObject(mem, old_image) == image && DeleteObject(image));
    CHECK(SelectObject(mem, old_pen) == pen && DeleteObject(pen));
    CHECK(SelectObject(mem, old_brush) == GetStockObject(18) && DeleteObject(brush));
    CHECK(DeleteDC(mem));
    CHECK(ReleaseDC(hwnd, dc));
    CHECK(DestroyWindow(hwnd) && UnregisterClassW(name, instance));
    test_out("user_gdi ok\n");
    ExitProcess(0);
}
