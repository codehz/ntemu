#include "win.h"

int _fltused = 1;

#define CHECK(x) do { if (!(x)) test_fail(__FILE__ ": " #x "\n", __LINE__); } while (0)
#define API __declspec(dllimport)
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateCompatibleBitmap(HANDLE, int, int);
API HANDLE SelectObject(HANDLE, HANDLE);
API HANDLE CreateSolidBrush(DWORD);
API HANDLE CreateRectRgn(int, int, int, int);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API int SaveDC(HANDLE);
API BOOL RestoreDC(HANDLE, int);
API DWORD SetPixel(HANDLE, int, int, DWORD);
API DWORD GetPixel(HANDLE, int, int);
API BOOL PatBlt(HANDLE, int, int, int, int, DWORD);
API int GetClipBox(HANDLE, int*);
API int GetClipRgn(HANDLE, HANDLE);
API int SelectClipRgn(HANDLE, HANDLE);
API int IntersectClipRect(HANDLE, int, int, int, int);
API int ExcludeClipRect(HANDLE, int, int, int, int);
API int OffsetClipRgn(HANDLE, int, int);
API BOOL PtVisible(HANDLE, int, int);
API BOOL RectVisible(HANDLE, const int*);
API int SetMapMode(HANDLE, int);
API int GetMapMode(HANDLE);
API BOOL SetWindowOrgEx(HANDLE, int, int, int*);
API BOOL SetViewportOrgEx(HANDLE, int, int, int*);
API BOOL SetWindowExtEx(HANDLE, int, int, int*);
API BOOL SetViewportExtEx(HANDLE, int, int, int*);
API BOOL LPtoDP(HANDLE, int*, int);
API BOOL DPtoLP(HANDLE, int*, int);
API int SetGraphicsMode(HANDLE, int);
API BOOL SetWorldTransform(HANDLE, const float*);
API BOOL GetWorldTransform(HANDLE, float*);
API BOOL MoveToEx(HANDLE, int, int, int*);

void mainCRTStartup(void) {
    HANDLE screen = GetDC(0), dc = CreateCompatibleDC(screen);
    HANDLE bitmap = CreateCompatibleBitmap(screen, 32, 24);
    HANDLE small = CreateCompatibleBitmap(screen, 4, 3);
    HANDLE brush = CreateSolidBrush(0x123456);
    CHECK(screen && dc && bitmap && small && brush);
    HANDLE old = SelectObject(dc, bitmap), old_brush = SelectObject(dc, brush);
    CHECK(old && old_brush && PatBlt(dc, 0, 0, 32, 24, 0x42));
    CHECK(MoveToEx(dc, 10, 12, 0));
    CHECK(SaveDC(dc) == 1);
    CHECK(IntersectClipRect(dc, 2, 3, 20, 21) == 2);
    CHECK(ExcludeClipRect(dc, 5, 6, 9, 10) == 3);
    int hole[] = {5, 6, 9, 10}, rect[4];
    CHECK(!RectVisible(dc, hole) && !PtVisible(dc, 6, 7) && PtVisible(dc, 4, 6));
    CHECK(SaveDC(dc) == 2);
    CHECK(OffsetClipRgn(dc, 1, 2) == 3 && !PtVisible(dc, 3, 3));
    CHECK(SelectClipRgn(dc, 0) == 2);
    CHECK(SelectObject(dc, small) == bitmap && SelectObject(dc, old_brush) == brush);
    CHECK(MoveToEx(dc, 0, 0, 0));
    CHECK(!RestoreDC(dc, 0) && !RestoreDC(dc, -3) && !RestoreDC(dc, 3));
    CHECK(RestoreDC(dc, -1));
    CHECK(MoveToEx(dc, 0, 0, rect) && rect[0] == 10 && rect[1] == 12);
    CHECK(GetClipBox(dc, rect) == 3 && rect[0] == 2 && rect[1] == 3 && rect[2] == 20 && rect[3] == 21);
    CHECK(PatBlt(dc, 0, 0, 32, 24, 0xf00021));
    HANDLE region = CreateRectRgn(0, 0, 1, 1);
    CHECK(region && GetClipRgn(dc, region) == 1);
    CHECK(SaveDC(dc) == 2 && RestoreDC(dc, 1) && !RestoreDC(dc, -1));
    CHECK(GetPixel(dc, 2, 3) == 0x123456 && !GetPixel(dc, 6, 7) && !GetPixel(dc, 20, 5));
    CHECK(SelectClipRgn(dc, region) == 3 && DeleteObject(region));
    CHECK(!PtVisible(dc, 7, 7) && SelectClipRgn(dc, 0) == 2);

    CHECK(SaveDC(dc) == 1 && SetMapMode(dc, 8) == 1);
    CHECK(SetWindowExtEx(dc, 2, 2, 0) && SetViewportExtEx(dc, 4, -6, 0));
    CHECK(SetWindowOrgEx(dc, 1, 2, 0) && SetViewportOrgEx(dc, 4, 18, 0));
    int points[] = {1, 2, 4, 5};
    CHECK(LPtoDP(dc, points, 2) && points[0] == 4 && points[1] == 18 && points[2] == 10 && points[3] == 9);
    CHECK(DPtoLP(dc, points, 2) && points[0] == 1 && points[1] == 2 && points[2] == 4 && points[3] == 5);
    CHECK(IntersectClipRect(dc, 3, 4, 6, 6) == 2);
    CHECK(SetPixel(dc, 4, 5, 0xabcdef) == 0xabcdef);
    CHECK(RestoreDC(dc, -1) && GetMapMode(dc) == 1 && GetPixel(dc, 10, 9) == 0xabcdef);

    const float world[] = {1, 0, 0, 1, 8, 9};
    float actual[6];
    CHECK(SaveDC(dc) == 1 && SetGraphicsMode(dc, 2) == 1);
    CHECK(SetWorldTransform(dc, world) && GetWorldTransform(dc, actual));
    CHECK(actual[4] == world[4] && actual[5] == world[5]);
    CHECK(SetPixel(dc, 3, 4, 0x010203) == 0x010203);
    CHECK(RestoreDC(dc, 1) && GetPixel(dc, 11, 13) == 0x010203);
    CHECK(SelectObject(dc, old) == bitmap && SelectObject(dc, old_brush) == brush);
    CHECK(DeleteObject(brush) && DeleteObject(bitmap) && DeleteObject(small));
    CHECK(DeleteDC(dc) && ReleaseDC(0, screen));
    test_out("user_dc ok\n");
    ExitProcess(0);
}
