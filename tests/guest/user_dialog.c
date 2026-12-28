#include "user_window.h"

typedef struct { HANDLE hwnd; unsigned msg; ULONG_PTR wp; LONG_PTR lp; DWORD time; int x, y; DWORD priv; } MSG;
__declspec(dllimport) HANDLE CreateDialogIndirectParamW(HANDLE, const WORD*, HANDLE, WNDPROC, LONG_PTR);
__declspec(dllimport) LONG_PTR DialogBoxIndirectParamW(HANDLE, const WORD*, HANDLE, WNDPROC, LONG_PTR);
__declspec(dllimport) BOOL EndDialog(HANDLE, LONG_PTR);
__declspec(dllimport) HANDLE GetDlgItem(HANDLE, int);
__declspec(dllimport) BOOL IsDialogMessageW(HANDLE, MSG*);
__declspec(dllimport) BOOL PostMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, unsigned, unsigned);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);

__declspec(dllimport) LONG_PTR GetWindowLongPtrW(HANDLE, int);
__declspec(dllimport) LONG_PTR SetWindowLongPtrW(HANDLE, int, LONG_PTR);
// DLGTEMPLATE followed by a DWORD-aligned default push button.
static const __declspec(align(4)) WORD layout[] = {
    0, 0x80c8, 0, 0, 1, 0, 0, 100, 60, 0, 0, 'D', 0,
    0,
    1, 0x5001, 0, 0, 10, 10, 40, 14, 1, 0xffff, 0x80, 'O', 'K', 0, 0
};

// DLGTEMPLATEEX with a font, help ID and a DWORD control identifier.
static const __declspec(align(4)) WORD extended[] = {
    1, 0xffff, 42, 0, 0, 0, 0x40, 0x80c8, 1, 0, 0, 100, 60,
    0, 0, 'D', 0, 9, 400, 0x100, 'A', 'r', 'i', 'a', 'l', 0,
    0, 0, 0, 0, 1, 0x5001, 10, 10, 40, 14, 1, 0, 0xffff, 0x80, 'O', 'K', 0, 0
};
__declspec(dllimport) BOOL IsWindowEnabled(HANDLE);
static HANDLE owner;
static HANDLE dialog;
static int modal, commands;

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0x110) {
        CHECK(lp == (LONG_PTR)&modal);
        if (modal) CHECK(!IsWindowEnabled(owner));
        dialog = hwnd;
        CHECK(GetWindowLongPtrW(hwnd, 8) == (LONG_PTR)proc);
        CHECK(!SetWindowLongPtrW(hwnd, 16, lp));
        CHECK(GetDlgItem(hwnd, 1));
        CHECK(PostMessageW((HANDLE)wp, 0x100, 13, 1)); // VK_RETURN
        return 1;
    }
    if (msg == 0x111) {
        CHECK(hwnd == dialog && wp == 1 && (HANDLE)lp == GetDlgItem(hwnd, 1));
        CHECK(GetWindowLongPtrW(hwnd, 16) == (LONG_PTR)&modal);
        ++commands;
        if (modal) CHECK(EndDialog(hwnd, 4321));
        else CHECK(DestroyWindow(hwnd));
        return 1;
    }
    return 0;
}

void mainCRTStartup(void) {
    instance = GetModuleHandleW(0);
    HANDLE hwnd = CreateDialogIndirectParamW(instance, layout, 0, proc, (LONG_PTR)&modal);
    CHECK(hwnd && hwnd == dialog);
    while (IsWindow(hwnd)) {
        MSG msg;
        CHECK(GetMessageW(&msg, 0, 0, 0) > 0);
        if (msg.msg == 0x100) CHECK(IsDialogMessageW(hwnd, &msg));
        else DispatchMessageW(&msg);
    }
    CHECK(commands == 1);
    modal = 1;
    owner = CreateWindowExW(0, L"STATIC", L"Owner", WS_POPUP, 0, 0, 80, 60, 0, 0, instance, 0);
    CHECK(owner && IsWindowEnabled(owner));
    CHECK(DialogBoxIndirectParamW(instance, extended, owner, proc, (LONG_PTR)&modal) == 4321);
    CHECK(IsWindowEnabled(owner) && DestroyWindow(owner));
    CHECK(commands == 2 && !IsWindow(dialog));
    test_out("user_dialog ok\n");
    ExitProcess(0);
}
