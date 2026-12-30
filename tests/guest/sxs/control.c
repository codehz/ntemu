#include "../user_window.h"

__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);

static LONG_PTR __stdcall widget(HANDLE hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    if (message == 0x401) return 1234;
    return DefWindowProcW(hwnd, message, wp, lp);
}

__declspec(dllexport) BOOL __stdcall RegisterClassNameW(const WORD* name) {
    if (!same_text(name, L"SxsWidget") && !same_text(name, L"SxsPlain")) return 0;
    WNDCLASSEXW wc = {sizeof(wc)};
    wc.style = 0x4000;
    wc.hInstance = GetModuleHandleW(L"sxs_control.dll");
    wc.lpfnWndProc = widget;
    wc.lpszClassName = name;
    return wc.hInstance && RegisterClassExW(&wc);
}
