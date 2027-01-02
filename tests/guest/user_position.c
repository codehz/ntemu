#include "user_window.h"

typedef struct { int left, top, right, bottom; } Rect;
typedef struct { HANDLE hwnd, after; int x, y, width, height; unsigned flags; } WindowPos;
typedef struct { unsigned length, flags, show; int points[4]; Rect normal; } Placement;
__declspec(dllimport) BOOL ShowWindow(HANDLE, int);
__declspec(dllimport) BOOL IsWindowVisible(HANDLE);
__declspec(dllimport) BOOL GetWindowRect(HANDLE, Rect*);
__declspec(dllimport) BOOL GetClientRect(HANDLE, Rect*);
__declspec(dllimport) BOOL GetWindowPlacement(HANDLE, Placement*);
__declspec(dllimport) BOOL SetWindowPlacement(HANDLE, const Placement*);
__declspec(dllimport) BOOL MoveWindow(HANDLE, int, int, int, int, BOOL);
__declspec(dllimport) BOOL SetWindowPos(HANDLE, HANDLE, int, int, int, int, unsigned);
__declspec(dllimport) HANDLE BeginDeferWindowPos(int);
__declspec(dllimport) HANDLE DeferWindowPos(HANDLE, HANDLE, HANDLE, int, int, int, int, unsigned);
__declspec(dllimport) BOOL EndDeferWindowPos(HANDLE);
__declspec(dllimport) HANDLE GetWindow(HANDLE, unsigned);
typedef struct { int x, y; } Point;
__declspec(dllimport) HANDLE WindowFromPoint(Point);
__declspec(dllimport) int SetWindowLongW(HANDLE, int, int);
__declspec(dllimport) int GetWindowLongW(HANDLE, int);
static unsigned phase, before;

static HANDLE parent;
static unsigned shown, hidden, changing, changed, sizes, moves, last_size, last_move, type;
static int adjust;
static int limit;
static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (hwnd == parent) {
        switch (msg) {
        case 0x7c:
        case 0x7d:
            if (phase) {
                unsigned* style = (unsigned*)lp;
                CHECK((int)wp == -16 && style[0] == before);
                if (msg == 0x7c) {
                    CHECK(phase == 1 && style[1] == (before | 0x100));
                    CHECK((unsigned)GetWindowLongW(hwnd, -16) == before);
                    style[1] |= 0x200;
                    phase = 2;
                } else {
                    CHECK(phase == 2 && style[1] == (before | 0x300));
                    CHECK((unsigned)GetWindowLongW(hwnd, -16) == style[1]);
                    phase = 0;
                }
            }
            break;
        case 0x18: if (wp) ++shown; else ++hidden; break;
        case 0x24:
            if (limit) {
                int* points = (int*)lp;
                points[6] = 480;
                points[7] = 320;
                points[8] = 720;
                points[9] = 540;
            }
            break;
        case 0x46: {
            WindowPos* pos = (WindowPos*)lp;
            CHECK(pos->hwnd == hwnd);
            ++changing;
            if (adjust) pos->width += 7;
            break;
        }
        case 0x47: {
            WindowPos* pos = (WindowPos*)lp;
            Rect rect;
            CHECK(pos->hwnd == hwnd && GetWindowRect(hwnd, &rect));
            CHECK(rect.left == pos->x && rect.right - rect.left == pos->width);
            ++changed;
            break;
        }
        case 5: ++sizes; type = (unsigned)wp; last_size = (unsigned)lp; break;
        case 3: ++moves; last_move = (unsigned)lp; break;
        }
    }
    return msg == WM_NCCREATE;
}

void mainCRTStartup(void) {
    const WORD* name = L"NtemuPosition";
    register_class(name, proc);
    parent = CreateWindowExW(0, name, L"Default", 0xcf0000, 0x80000000, 0, 0x80000000, 0,
                             0, 0, instance, 0);
    Rect initial;
    CHECK(parent && GetClientRect(parent, &initial) && initial.right > 0 && initial.bottom > 0);
    CHECK(!ShowWindow(parent, 10) && sizes == 1);
    CHECK(last_size == ((unsigned)initial.bottom << 16 | (unsigned)initial.right));
    before = GetWindowLongW(parent, -16);
    phase = 1;
    CHECK((unsigned)SetWindowLongW(parent, -16, before | 0x100) == before && !phase);
    CHECK((unsigned)GetWindowLongW(parent, -16) == (before | 0x300));
    CHECK(DestroyWindow(parent));
    // A stale saved rectangle can be passed at creation and again on show.
    parent = CreateWindowExW(0, name, L"Restore", 0xcf0000, 0, 0, 5, 5, 0, 0, instance, 0);
    CHECK(parent && GetClientRect(parent, &initial) && initial.right > 0 && initial.bottom > 0);
    Placement saved = {.length = sizeof(saved), .show = 1};
    CHECK(SetWindowPlacement(parent, &saved) && IsWindowVisible(parent));
    CHECK(GetClientRect(parent, &initial) && initial.right > 0 && initial.bottom > 0);
    CHECK(GetWindowPlacement(parent, &saved) && saved.normal.right > saved.normal.left);
    saved.normal = (Rect){23, 17, 623, 417};
    CHECK(SetWindowPlacement(parent, &saved) && GetWindowRect(parent, &initial));
    CHECK(initial.left == 23 && initial.top == 17 && initial.right == 623 && initial.bottom == 417);
    limit = 1;
    CHECK(SetWindowPos(parent, 0, 0, 0, 100, 800, 0x16));
    CHECK(GetWindowRect(parent, &initial));
    CHECK(initial.right - initial.left == 480 && initial.bottom - initial.top == 540);
    CHECK(GetClientRect(parent, &initial));
    CHECK(last_size == ((unsigned)initial.bottom << 16 | (unsigned)initial.right));
    limit = 0;
    CHECK(DestroyWindow(parent));
    shown = sizes = 0;
    parent = create_window(name, L"Position", 0);
    HANDLE child = create_window(name, L"Child", parent);
    HANDLE other = create_window(name, L"Other", parent);
    CHECK(!IsWindowVisible(parent));
    CHECK(!ShowWindow(child, 5) && !IsWindowVisible(child));
    CHECK(!ShowWindow(parent, 5) && IsWindowVisible(child));
    CHECK(ShowWindow(parent, 5) && shown == 1);
    CHECK(MoveWindow(child, 8, 9, 40, 22, 0));
    CHECK(GetWindow(parent, 5) == child);
    CHECK(SetWindowPos(other, 0, 0, 0, 0, 0, 0x13));
    CHECK(GetWindow(parent, 5) == other);
    changing = changed = moves = sizes = 0;
    adjust = 1;
    CHECK(MoveWindow(parent, -10, 20, 123, 90, 1));
    adjust = 0;
    CHECK(changing == 1 && changed == 1 && moves == 1 && sizes == 1);
    CHECK(last_move == ((20u << 16) | 0xfff6) && last_size == ((90u << 16) | 130));
    Rect r;
    CHECK(GetWindowRect(child, &r) && r.left == -2 && r.top == 29 && r.right == 38 && r.bottom == 51);
    CHECK(WindowFromPoint((Point){-1, 30}) == child);
    CHECK(WindowFromPoint((Point){38, 30}) == parent);
    // A dialog group box precedes the controls it encloses in Z order.
    HANDLE group = CreateWindowExW(0, L"Button", L"Group", 0x50000007, 52, 5, 70, 70, parent, 0, instance, 0);
    HANDLE label = CreateWindowExW(0, L"Static", L"Value", 0x50000000, 52, 26, 25, 22, parent, 0, instance, 0);
    HANDLE edit = CreateWindowExW(0, L"Edit", L"", 0x50000000, 60, 26, 45, 22, parent, 0, instance, 0);
    CHECK(group && label && edit && GetWindowRect(edit, &r));
    Point inside = {r.left + 5, r.top + 5};
    CHECK(WindowFromPoint(inside) == edit);
    CHECK(DestroyWindow(edit) && WindowFromPoint(inside) == parent);
    CHECK(DestroyWindow(label) && DestroyWindow(group));
    CHECK(GetClientRect(parent, &r) && !r.left && !r.top && r.right == 130 && r.bottom == 90);
    CHECK(SetWindowPos(parent, 0, 31, 17, 0, 0, 0x415));
    CHECK(changing == 1 && changed == 2 && moves == 2 && sizes == 1);
    CHECK(SetWindowPos(parent, 0, 0, 0, 200, 100, 0x16));
    CHECK(moves == 2 && sizes == 2);
    CHECK(GetWindowRect(parent, &r) && r.left == 31 && r.top == 17 && r.right == 231 && r.bottom == 117);
    CHECK(ShowWindow(parent, 6) && type == 1 && !last_size);
    Placement placement;
    placement.length = sizeof(placement);
    CHECK(GetWindowPlacement(parent, &placement) && placement.show == 2 && placement.normal.left == 31);
    CHECK(ShowWindow(parent, 9) && type == 0 && last_size == ((100u << 16) | 200));
    CHECK(ShowWindow(parent, 3) && type == 2);
    CHECK(GetWindowPlacement(parent, &placement) && placement.show == 3);
    CHECK(placement.normal.left == 31 && placement.normal.top == 17 &&
          placement.normal.right == 231 && placement.normal.bottom == 117);
    CHECK(ShowWindow(parent, 9) && type == 0);
    CHECK(GetWindowRect(parent, &r) && r.left == 31 && r.top == 17 && r.right == 231 && r.bottom == 117);
    CHECK(ShowWindow(parent, 0) && hidden == 1 && !IsWindowVisible(child));
    CHECK(SetWindowPos(parent, 0, 0, 0, 0, 0, 0x57) && IsWindowVisible(child));
    CHECK(SetWindowPos(parent, 0, 0, 0, 0, 0, 0x97) && !IsWindowVisible(parent));
    HANDLE batch = BeginDeferWindowPos(2);
    CHECK(batch && (batch = DeferWindowPos(batch, child, 0, 12, 13, 0, 0, 0x15)));
    CHECK((batch = DeferWindowPos(batch, child, 0, 0, 0, 31, 32, 0x16)));
    CHECK(GetClientRect(child, &r) && r.right == 40);
    CHECK(EndDeferWindowPos(batch));
    CHECK(GetWindowRect(child, &r) && r.left == 43 && r.top == 30 && r.right == 74 && r.bottom == 62);
    placement.show = 1;
    placement.normal = (Rect){42, 28, 260, 180};
    CHECK(SetWindowPlacement(parent, &placement) && IsWindowVisible(parent));
    CHECK(GetWindowRect(parent, &r) && r.left == 42 && r.top == 28 && r.right == 260 && r.bottom == 180);
    placement.show = 3;
    placement.normal.left = 38;
    CHECK(SetWindowPlacement(parent, &placement) && type == 2);
    // Replacing an already-maximized placement must not resize the live
    // window to the new restore bounds, even for a single WM_SIZE.
    sizes = 0;
    placement.normal = (Rect){50, 34, 350, 234};
    CHECK(SetWindowPlacement(parent, &placement) && !sizes);
    CHECK(GetWindowPlacement(parent, &placement) && placement.show == 3);
    CHECK(placement.normal.left == 50 && placement.normal.right == 350);
    CHECK(ShowWindow(parent, 6) && type == 1);
    CHECK(ShowWindow(parent, 9) && type == 2);
    CHECK(ShowWindow(parent, 9) && type == 0 && GetWindowRect(parent, &r));
    CHECK(r.left == 50 && r.top == 34 && r.right == 350 && r.bottom == 234);
    placement.show = 2;
    placement.flags = 3; // WPF_SETMINPOSITION | WPF_RESTORETOMAXIMIZED
    placement.points[0] = 10;
    placement.points[1] = 20;
    placement.normal = (Rect){38, 28, 260, 180};
    CHECK(SetWindowPlacement(parent, &placement) && type == 1);
    CHECK(GetWindowPlacement(parent, &placement) && placement.show == 2 && !placement.flags);
    CHECK(placement.points[0] == 10 && placement.points[1] == 20);
    CHECK(ShowWindow(parent, 9) && type == 2);
    CHECK(ShowWindow(parent, 9) && GetWindowRect(parent, &r) && r.left == 38 && r.right == 260);
    CHECK(ShowWindow(parent, 6) && ShowWindow(parent, 9) && type == 0);
    CHECK(DestroyWindow(parent));
    CHECK(!MoveWindow(parent, 1, 2, 3, 4, 0) && GetLastError() == 1400);
    CHECK(UnregisterClassW(name, instance));
    test_out("user_position ok\n");
    ExitProcess(0);
}
