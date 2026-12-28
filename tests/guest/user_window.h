#pragma once
#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail(__FILE__ ": " #x "\n", __LINE__); } while (0)
#define WM_CREATE 1
#define WM_DESTROY 2
#define WM_NCCREATE 0x81
#define WM_NCDESTROY 0x82
#define WS_POPUP 0x80000000u
#define WS_CHILD 0x40000000u
#define HWND_MESSAGE ((HANDLE)-3)

typedef long long LONG_PTR;
typedef LONG_PTR (__stdcall *WNDPROC)(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
typedef struct {
    unsigned cbSize, style;
    WNDPROC lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HANDLE hInstance, hIcon, hCursor, hbrBackground;
    const WORD *lpszMenuName, *lpszClassName;
    HANDLE hIconSm;
} WNDCLASSEXW;

typedef struct {
    void* lpCreateParams;
    HANDLE hInstance, hMenu, hwndParent;
    int cy, cx, y, x;
    long style;
    const WORD *lpszName, *lpszClass;
    DWORD dwExStyle;
} CREATESTRUCTW;

__declspec(dllimport) HANDLE GetModuleHandleW(const WORD*);
__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) WORD RegisterClassExW(const WNDCLASSEXW*);
__declspec(dllimport) BOOL UnregisterClassW(const WORD*, HANDLE);
__declspec(dllimport) HANDLE CreateWindowExW(DWORD, const WORD*, const WORD*, DWORD, int, int, int, int,
                                           HANDLE, HANDLE, HANDLE, void*);
__declspec(dllimport) BOOL DestroyWindow(HANDLE);
__declspec(dllimport) BOOL IsWindow(HANDLE);

static HANDLE instance;

static void register_class(const WORD* name, WNDPROC proc) {
    WNDCLASSEXW wc;
    test_zero(&wc, sizeof(wc));
    instance = GetModuleHandleW(0);
    CHECK(instance);
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = instance;
    wc.lpszClassName = name;
    CHECK(RegisterClassExW(&wc));
}

static HANDLE create_window(const WORD* name, const WORD* title, HANDLE parent) {
    DWORD style = parent && parent != HWND_MESSAGE ? WS_CHILD : WS_POPUP;
    HANDLE hwnd = CreateWindowExW(0, name, title, style, 0, 0, 80, 60, parent, 0, instance, 0);
    CHECK(hwnd && IsWindow(hwnd));
    return hwnd;
}

static inline BOOL same_text(const WORD* a, const WORD* b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) ++a, ++b;
    return *a == *b;
}
