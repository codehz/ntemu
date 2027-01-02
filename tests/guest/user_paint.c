#include "user_window.h"

typedef struct { int left, top, right, bottom; } RECT;
typedef struct {
    HANDLE dc;
    BOOL erase;
    RECT rect;
    BOOL restore, update;
    unsigned char reserved[32];
} PAINTSTRUCT;
typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wp;
    LONG_PTR lp;
    DWORD time;
    int x, y;
    DWORD private_data;
} MSG;

__declspec(dllimport) HANDLE BeginPaint(HANDLE, PAINTSTRUCT*);
__declspec(dllimport) BOOL EndPaint(HANDLE, const PAINTSTRUCT*);
__declspec(dllimport) BOOL InvalidateRect(HANDLE, const RECT*, BOOL);
__declspec(dllimport) BOOL ValidateRect(HANDLE, const RECT*);
__declspec(dllimport) BOOL GetUpdateRect(HANDLE, RECT*, BOOL);
__declspec(dllimport) BOOL UpdateWindow(HANDLE);
__declspec(dllimport) BOOL RedrawWindow(HANDLE, const RECT*, HANDLE, DWORD);
__declspec(dllimport) HANDLE WindowFromDC(HANDLE);
__declspec(dllimport) int ScrollWindowEx(HANDLE, int, int, const RECT*, const RECT*, HANDLE, RECT*, DWORD);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) DWORD GetQueueStatus(unsigned);
__declspec(dllimport) BOOL SetCursorPos(int, int);
__declspec(dllimport) DWORD GetMessagePos(void);
__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) BOOL PtVisible(HANDLE, int, int);
__declspec(dllimport) BOOL ShowWindow(HANDLE, int);

static const WORD name[] = L"NtemuPaint";
static const RECT first = {-3, 2, 12, 16}, second = {30, 20, 91, 80};
static RECT painted;
static unsigned paints, erases, frames;
static BOOL reinvalidate;

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    (void)lp;
    if (message == WM_NCCREATE) return 1;
    if (message == 0x85) {
        CHECK(wp == 1);
        ++frames;
        return 0;
    }
    if (message == 0x14) {
        CHECK(wp != 0);
        ++erases;
        return 1;
    }
    if (message == 15) {
        PAINTSTRUCT ps;
        HANDLE dc = BeginPaint(hwnd, &ps);
        CHECK(dc && ps.dc == dc && !ps.erase);
        CHECK(WindowFromDC(dc) == hwnd);
        CHECK(!GetUpdateRect(hwnd, 0, 0));
        ++paints;
        painted = ps.rect;
        if (reinvalidate) CHECK(InvalidateRect(hwnd, &second, 0));
        CHECK(EndPaint(hwnd, &ps));
    }
    return 0;
}

void mainCRTStartup(void) {
    register_class(name, proc);
    HANDLE w = create_window(name, name, 0);
    RECT r;
    MSG m;
    CHECK(InvalidateRect(w, 0, 1) && UpdateWindow(w) && !paints && !GetUpdateRect(w, 0, 0));
    ShowWindow(w, 5);
    CHECK(ValidateRect(w, 0));
    CHECK(InvalidateRect(w, &first, 1));
    CHECK(InvalidateRect(w, &second, 0));
    CHECK(GetUpdateRect(w, &r, 0));
    CHECK(r.left == 0 && r.top == 2 && r.right == 80 && r.bottom == 60);
    CHECK((GetQueueStatus(0x20) & 0x200020) == 0x200020);
    CHECK(ValidateRect(w, &second));
    CHECK(PostMessageW(w, 0x8001, 0, 0));
    CHECK(PeekMessageW(&m, w, 0, 0, 1) && m.message == 0x8001);
    CHECK(!PeekMessageW(&m, w, 16, 17, 1));
    CHECK(SetCursorPos(186, 37));
    CHECK(PeekMessageW(&m, w, 15, 15, 1) && m.message == 15 && m.hwnd == w);
    CHECK(m.x == 186 && m.y == 37 && GetMessagePos() == (186 | (37 << 16)));
    CHECK(PeekMessageW(&m, w, 15, 15, 1));
    reinvalidate = 1;
    DispatchMessageW(&m);
    CHECK(paints == 1 && erases == 1);
    CHECK(!painted.left && painted.top == 2 && painted.right == 12 && painted.bottom == 16);
    reinvalidate = 0;
    CHECK(UpdateWindow(w));
    CHECK(paints == 2 && erases == 1);
    CHECK(painted.left == 30 && painted.top == 20 && painted.right == 80 && painted.bottom == 60);
    CHECK(UpdateWindow(w) && paints == 2);
    CHECK(!PeekMessageW(&m, w, 15, 15, 1));
    CHECK(RedrawWindow(w, 0, 0, 0x101));
    CHECK(paints == 3 && !painted.left && !painted.top && painted.right == 80 && painted.bottom == 60);
    CHECK(InvalidateRect(w, 0, 0));
    RECT left = {0, 0, 40, 60}, right = {40, 0, 80, 60};
    CHECK(ValidateRect(w, &left));
    CHECK(GetUpdateRect(w, &r, 0) && r.left == 40);
    CHECK(ValidateRect(w, &right));
    CHECK(!GetUpdateRect(w, &r, 0) && !r.right && !r.bottom);
    CHECK(ScrollWindowEx(w, 0, 20, &first, &left, 0, &r, 2) == 2);
    CHECK(r.left == 0 && r.top == 2 && r.right == 12 && r.bottom == 16);
    CHECK(GetUpdateRect(w, &r, 0) && r.top == 2 && r.bottom == 16);
    CHECK(UpdateWindow(w));
    unsigned before = paints;
    CHECK(RedrawWindow(w, 0, 0, 0x401) && RedrawWindow(w, 0, 0, 0x401));
    CHECK(!frames && PeekMessageW(&m, w, 15, 15, 1));
    DispatchMessageW(&m);
    CHECK(frames == 1 && paints == before + 1);
    CHECK(RedrawWindow(w, 0, 0, 0x401) && RedrawWindow(w, 0, 0, 0x808));
    CHECK(UpdateWindow(w) && frames == 1 && paints == before + 1);
    CHECK(RedrawWindow(w, 0, 0, 0x601) && frames == 2 && paints == before + 1);
    CHECK(UpdateWindow(w) && frames == 2 && paints == before + 2);
    CHECK(RedrawWindow(w, &left, 0, 0x501) && frames == 2 && paints == before + 3);
    CHECK(RedrawWindow(w, 0, 0, 0x501) && frames == 3 && paints == before + 4);
    HANDLE front = create_window(name, L"front", w);
    HANDLE back = create_window(name, L"back", w);
    ShowWindow(front, 5);
    ShowWindow(back, 5);
    CHECK(InvalidateRect(back, 0, 1) && InvalidateRect(front, 0, 1));
    CHECK(PeekMessageW(&m, w, 15, 15, 1) && m.hwnd == front);
    DispatchMessageW(&m);
    CHECK(PeekMessageW(&m, w, 15, 15, 1) && m.hwnd == back);
    DispatchMessageW(&m);
    CHECK(DestroyWindow(front) && DestroyWindow(back));
    // The tab behind a page must still paint its exposed strip, not the page.
    HANDLE page = CreateWindowExW(0, name, L"page", 0x50000000, 4, 12, 60, 40, w, 0, instance, 0);
    HANDLE tab = CreateWindowExW(0, name, L"tab", 0x54000000, 2, 2, 70, 56, w, 0, instance, 0);
    CHECK(page && tab);
    HANDLE dc = GetDC(tab);
    CHECK(dc && PtVisible(dc, 3, 9) && !PtVisible(dc, 3, 10) && PtVisible(dc, 62, 10));
    CHECK(ReleaseDC(tab, dc));
    HANDLE field = CreateWindowExW(0, name, L"field", 0x50000000, 0, 0, 20, 16, page, 0, instance, 0);
    CHECK(field);
    CHECK(InvalidateRect(field, 0, 1) && GetUpdateRect(field, 0, 0));
    CHECK(ShowWindow(page, 0));
    before = paints;
    CHECK(!GetUpdateRect(field, 0, 0) && InvalidateRect(field, 0, 1) && UpdateWindow(field));
    CHECK(paints == before && !PeekMessageW(&m, field, 15, 15, 1));
    dc = GetDC(field);
    CHECK(dc && !PtVisible(dc, 1, 1) && ReleaseDC(field, dc));
    dc = GetDC(tab);
    CHECK(dc && PtVisible(dc, 3, 10) && ReleaseDC(tab, dc));
    ShowWindow(page, 5);
    CHECK(UpdateWindow(page) && GetUpdateRect(field, 0, 0));
    CHECK(UpdateWindow(field) && paints == before + 2);
    ShowWindow(w, 6);
    CHECK(InvalidateRect(field, 0, 1) && !GetUpdateRect(field, 0, 0));
    ShowWindow(w, 9);
    CHECK(UpdateWindow(w) && UpdateWindow(page) && GetUpdateRect(field, 0, 0));
    CHECK(DestroyWindow(tab) && DestroyWindow(page));
    HANDLE empty = CreateWindowExW(0, name, L"hidden", WS_POPUP, 0, 0, 0, 0, 0, 0, instance, 0);
    CHECK(empty);
    HANDLE nested = create_window(name, L"nested", empty);
    CHECK(InvalidateRect(nested, 0, 1) && UpdateWindow(nested));
    CHECK(!GetUpdateRect(nested, 0, 0) && DestroyWindow(empty));
    CHECK(InvalidateRect(w, 0, 0));
    CHECK(DestroyWindow(w));
    CHECK(!PeekMessageW(&m, 0, 15, 15, 1));
    CHECK(UnregisterClassW(name, instance));
    test_out("user_paint ok\n");
    ExitProcess(0);
}
