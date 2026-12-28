#include "user_window.h"

__declspec(dllimport) HANDLE LoadMenuW(HANDLE, const WORD*);
__declspec(dllimport) HANDLE GetMenu(HANDLE);
__declspec(dllimport) HANDLE GetSubMenu(HANDLE, int);
__declspec(dllimport) BOOL SetMenu(HANDLE, HANDLE);
__declspec(dllimport) DWORD GetMenuItemID(HANDLE, int);
__declspec(dllimport) int GetMenuStringW(HANDLE, DWORD, WORD*, int, DWORD);
__declspec(dllimport) DWORD EnableMenuItem(HANDLE, DWORD, DWORD);
__declspec(dllimport) DWORD CheckMenuItem(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL AppendMenuW(HANDLE, DWORD, ULONG_PTR, const WORD*);
__declspec(dllimport) BOOL RemoveMenu(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) int TrackPopupMenuEx(HANDLE, DWORD, int, int, HANDLE, void*);
__declspec(dllimport) BOOL PeekMessageW(void*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(void*);
__declspec(dllimport) ULONG_PTR SetTimer(HANDLE, ULONG_PTR, DWORD, void*);
__declspec(dllimport) BOOL KillTimer(HANDLE, ULONG_PTR);
__declspec(dllimport) BOOL EndMenu(void);

__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetClientRect(HANDLE, long*);
static unsigned command, initialized;
static int timed_out;
static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == WM_NCCREATE) return 1;
    if (msg == 0x117) ++initialized;
    if (msg == 0x113 && wp == 42) {
        CHECK(KillTimer(hwnd, wp));
        timed_out = 1;
        CHECK(EndMenu());
    }
    if (msg == 0x111) {
        CHECK(lp == 0);
        command = wp;
    }
    return 0;
}

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD GetLastError(void);

typedef HANDLE (*Create)(void);
typedef int (*Query)(HANDLE);

void mainCRTStartup(void) {
    HANDLE user = LoadLibraryW(L"user32.dll");
    CHECK(user);
    Create create = (Create)GetProcAddress(user, "CreateMenu");
    Create popup = (Create)GetProcAddress(user, "CreatePopupMenu");
    Query destroy = (Query)GetProcAddress(user, "DestroyMenu");
    Query valid = (Query)GetProcAddress(user, "IsMenu");
    Query count = (Query)GetProcAddress(user, "GetMenuItemCount");
    CHECK(create && popup && destroy && valid && count);

    HANDLE a = create(), b = popup();
    CHECK(a && b && a != b);
    CHECK(valid(a) && valid(b) && !valid(0));
    CHECK(count(a) == 0 && count(b) == 0);
    CHECK(destroy(a));
    CHECK(!valid(a) && count(a) == -1 && valid(b));
    CHECK(!destroy(a) && GetLastError() == 1401);

    // The freed slot can be reused, but its old generation must stay invalid.
    HANDLE replacement = create();
    CHECK(replacement && replacement != a && replacement != b);
    CHECK(!valid(a) && !destroy(a));
    CHECK(valid(replacement) && count(replacement) == 0);
    CHECK(destroy(replacement) && destroy(b));
    CHECK(!valid(replacement) && !valid(b));
    register_class(L"MenuTest", proc);
    HANDLE bar = LoadMenuW(instance, (const WORD*)100);
    CHECK(bar && count(bar) == 2);
    HANDLE file = GetSubMenu(bar, 0);
    CHECK(file && count(file) == 4 && GetMenuItemID(file, 0) == 101);
    WORD label[32];
    CHECK(GetMenuStringW(file, 101, label, 32, 0) == 5 && same_text(label, L"&Open"));
    CHECK(EnableMenuItem(bar, 101, 3) == 0);
    CHECK(CheckMenuItem(file, 103, 8) == 0 && CheckMenuItem(file, 103, 0) == 8);
    CHECK(AppendMenuW(file, 0, 104, L"Extra"));
    CHECK(RemoveMenu(file, 104, 0) && count(file) == 4);
    HANDLE hwnd = CreateWindowExW(0, L"MenuTest", L"", 0xc00000, 0, 0, 400, 300, 0, bar, instance, 0);
    CHECK(hwnd && GetMenu(hwnd) == bar);
    long attached[4], detached[4];
    CHECK(GetClientRect(hwnd, attached));
    CHECK(SetMenu(hwnd, 0) && !GetMenu(hwnd));
    CHECK(GetClientRect(hwnd, detached) && detached[3] > attached[3]);
    CHECK(SetMenu(hwnd, bar) && GetMenu(hwnd) == bar);
    // Unlike posted keys, timers run only after the popup's WM_PAINT
    // has been consumed. An unvalidated popup starves this dismissal.
    CHECK(SetTimer(hwnd, 42, 20, 0));
    CHECK(!TrackPopupMenuEx(file, 0x100, 30, 50, hwnd, 0));
    CHECK(timed_out);
    HANDLE edit = GetSubMenu(bar, 1);
    CHECK(PostMessageW(hwnd, 0x100, 'Z', 0) && PostMessageW(hwnd, 0x100, 'I', 0));
    CHECK(TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0) == 202);
    for (int key = 27; key <= 37; key += 10) { // Escape and Left return one level
        CHECK(PostMessageW(hwnd, 0x100, 'Z', 0) && PostMessageW(hwnd, 0x100, key, 0));
        CHECK(PostMessageW(hwnd, 0x100, 'C', 0));
        CHECK(TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0) == 201);
    }
    CHECK(PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(file, 0x100, 30, 50, hwnd, 0) == 103);
    CHECK(initialized && !command);
    CHECK(PostMessageW(hwnd, 0x100, 27, 0));
    CHECK(!TrackPopupMenuEx(file, 0x100, 30, 50, hwnd, 0));
    CHECK(PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(file, 0, 30, 50, hwnd, 0));
    ULONG_PTR msg[6];
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 103);
    command = 0;
    CHECK(PostMessageW(hwnd, 0x202, 0, (80 << 16) | 12));
    DefWindowProcW(hwnd, 0xa1, 5, (40 << 16) | 18);
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 103);
    command = 0;
    CHECK(PostMessageW(hwnd, 0x100, 'C', 0));
    DefWindowProcW(hwnd, 0x112, 0xf100, 'e');
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 201);
    CHECK(DestroyWindow(hwnd) && !valid(bar) && !valid(file));
    WNDCLASSEXW wc;
    test_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.hInstance = instance;
    wc.lpszClassName = L"ClassMenu";
    wc.lpszMenuName = (const WORD*)100;
    wc.lpfnWndProc = proc;
    CHECK(RegisterClassExW(&wc));
    hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0xc00000, 0, 0, 400, 300, 0, 0, instance, 0);
    CHECK(hwnd && count(GetMenu(hwnd)) == 2);
    CHECK(DestroyWindow(hwnd));
    test_out("user_menu ok\n");
    ExitProcess(0);
}
