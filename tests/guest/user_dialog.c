#include "user_window.h"

typedef struct { HANDLE hwnd; unsigned msg; ULONG_PTR wp; LONG_PTR lp; DWORD time; int x, y; DWORD priv; } MSG;
__declspec(dllimport) HANDLE CreateDialogIndirectParamW(HANDLE, const WORD*, HANDLE, WNDPROC, LONG_PTR);
__declspec(dllimport) DWORD GetDialogBaseUnits(void);
__declspec(dllimport) BOOL GetClientRect(HANDLE, int*);
__declspec(dllimport) BOOL MapDialogRect(HANDLE, int*);
__declspec(dllimport) LONG_PTR DialogBoxIndirectParamW(HANDLE, const WORD*, HANDLE, WNDPROC, LONG_PTR);
__declspec(dllimport) BOOL EndDialog(HANDLE, LONG_PTR);
__declspec(dllimport) HANDLE GetDlgItem(HANDLE, int);
__declspec(dllimport) BOOL IsDialogMessageW(HANDLE, MSG*);
__declspec(dllimport) BOOL PostMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, unsigned, unsigned);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) DWORD GetBkColor(HANDLE);
__declspec(dllimport) DWORD GetSysColor(int);
__declspec(dllimport) HANDLE GetSysColorBrush(int);
__declspec(dllimport) DWORD GetPixel(HANDLE, int, int);

__declspec(dllimport) LONG_PTR GetWindowLongPtrW(HANDLE, int);
__declspec(dllimport) LONG_PTR SetWindowLongPtrW(HANDLE, int, LONG_PTR);
__declspec(dllimport) HANDLE GetFocus(void);
__declspec(dllimport) HANDLE SetFocus(HANDLE);
__declspec(dllimport) HANDLE GetCapture(void);
__declspec(dllimport) HANDLE SetCapture(HANDLE);
__declspec(dllimport) HANDLE GetActiveWindow(void);
__declspec(dllimport) HANDLE GetForegroundWindow(void);
__declspec(dllimport) HANDLE SetActiveWindow(HANDLE);
__declspec(dllimport) BOOL EnableWindow(HANDLE, BOOL);
__declspec(dllimport) BOOL SetKeyboardState(BYTE*);
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) HANDLE GetNextDlgGroupItem(HANDLE, HANDLE, BOOL);
__declspec(dllimport) int MessageBoxW(HANDLE, const WORD*, const WORD*, unsigned);
__declspec(dllimport) HANDLE FindWindowW(const WORD*, const WORD*);
typedef void (__stdcall *TIMERPROC)(HANDLE, unsigned, ULONG_PTR, DWORD);
__declspec(dllimport) ULONG_PTR SetTimer(HANDLE, ULONG_PTR, unsigned, TIMERPROC);
__declspec(dllimport) BOOL KillTimer(HANDLE, ULONG_PTR);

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

static HANDLE owner_child;

static LONG_PTR __stdcall nested(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg != 0x110) return 0;
    HANDLE parent = (HANDLE)lp;
    CHECK(!IsWindowEnabled(parent) && !IsWindowEnabled(owner));
    CHECK(!GetCapture());
    SetActiveWindow(hwnd);
    SetFocus((HANDLE)wp);
    SetFocus(owner_child);
    SetActiveWindow(owner);
    CHECK(GetFocus() == (HANDLE)wp && GetActiveWindow() == hwnd);
    CHECK(GetForegroundWindow() == hwnd);
    if (parent == owner) {
        CHECK(DialogBoxIndirectParamW(instance, extended, hwnd, nested, (LONG_PTR)hwnd) == 22);
        CHECK(IsWindowEnabled(hwnd) && !IsWindowEnabled(owner));
        CHECK(GetFocus() == (HANDLE)wp && GetActiveWindow() == hwnd);
    }
    CHECK(EndDialog(hwnd, parent == owner ? 11 : 22));
    return 1;
}

static LONG_PTR __stdcall background(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg != 0x136) return 0;
    CHECK(wp && (HANDLE)lp == hwnd);
    return (LONG_PTR)GetSysColorBrush(13); // COLOR_HIGHLIGHT, not COLOR_BTNFACE
}

static void dialog_erase(void) {
    HANDLE dlg = CreateDialogIndirectParamW(instance, layout, 0, background, 0);
    CHECK(dlg);
    HANDLE dc = GetDC(dlg);
    CHECK(dc && SendMessageW(dlg, 0x14, (ULONG_PTR)dc, 0));
    CHECK(GetPixel(dc, 1, 1) == GetSysColor(13));
    CHECK(ReleaseDC(dlg, dc) && DestroyWindow(dlg));
}

static void navigation(void) {
    HANDLE dlg = CreateDialogIndirectParamW(instance, layout, 0, 0, 0);
    CHECK(dlg);
    HANDLE ok = GetDlgItem(dlg, 1);
    // Without DS_SETFONT the template must use the system dialog units.
    DWORD units = GetDialogBaseUnits();
    int rect[4], mapped[] = {0, 0, 40, 14};
    CHECK((units & 0xffff) && (units >> 16));
    CHECK(MapDialogRect(dlg, mapped) && GetClientRect(ok, rect));
    CHECK(rect[2] == mapped[2] && rect[3] == mapped[3]);
    CHECK(rect[2] == 10 * (int)(units & 0xffff) && rect[3] == (14 * (int)(units >> 16) + 4) / 8);
    HANDLE dc = GetDC(ok);
    CHECK(dc && (HANDLE)SendMessageW(dlg, 0x138, (ULONG_PTR)dc, (LONG_PTR)ok) == GetSysColorBrush(15));
    CHECK(GetBkColor(dc) == GetSysColor(15));
    CHECK((HANDLE)SendMessageW(dlg, 0x133, (ULONG_PTR)dc, (LONG_PTR)ok) == GetSysColorBrush(5));
    CHECK(GetBkColor(dc) == GetSysColor(5) && ReleaseDC(ok, dc));
    HANDLE a = CreateWindowExW(0, L"Button", L"A", 0x50030009, 0, 0, 32, 18, dlg, (HANDLE)3, instance, 0);
    HANDLE b = CreateWindowExW(0, L"Button", L"B", 0x50000009, 0, 20, 32, 18, dlg, (HANDLE)4, instance, 0);
    CHECK(ok && a && b && GetDlgItem(dlg, 4) == b);
    CHECK(GetNextDlgGroupItem(dlg, a, 0) == b);
    CHECK(SendMessageW(dlg, 0x400, 0, 0) == 0x534b0001); // DM_GETDEFID
    SetFocus(ok);
    MSG key = {ok, 0x100, 9, 1};
    CHECK(IsDialogMessageW(dlg, &key) && GetFocus() == a);
    key.hwnd = a;
    BYTE keys[256] = {0};
    keys[16] = 128;
    CHECK(SetKeyboardState(keys));
    CHECK(IsDialogMessageW(dlg, &key) && GetFocus() == ok);
    keys[16] = 0;
    CHECK(SetKeyboardState(keys));
    SetFocus(a);
    key.wp = 39;
    CHECK(IsDialogMessageW(dlg, &key) && GetFocus() == b);
    CHECK(SendMessageW(b, 0xf0, 0, 0) == 1);
    CHECK(DestroyWindow(dlg));
}

static unsigned action;
static void __stdcall dismiss(HANDLE hwnd, unsigned msg, ULONG_PTR timer, DWORD time) {
    HANDLE box = FindWindowW(L"#32770", L"Dialog test");
    CHECK(box && !IsWindowEnabled(owner));
    CHECK(KillTimer(0, timer));
    HANDLE button = GetDlgItem(box, 1);
    CHECK(button && GetDlgItem(box, 2));
    int rect[4];
    CHECK(GetClientRect(button, rect) && rect[2] > 5 && rect[3] > 5);
    if (action) CHECK(PostMessageW(button, 0x100, action, 1));
    else {
        CHECK(PostMessageW(button, 0x201, 1, 0x50005));
        CHECK(PostMessageW(button, 0x202, 0, 0x50005));
    }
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
    CHECK(IsWindowEnabled(owner));
    CHECK(commands == 2 && !IsWindow(dialog));
    navigation();
    dialog_erase();
    owner_child = create_window(L"Button", L"Owner child", owner);
    SetActiveWindow(owner);
    SetFocus(owner_child);
    SetCapture(owner_child);
    CHECK(GetCapture() == owner_child && GetFocus() == owner_child);
    CHECK(DialogBoxIndirectParamW(instance, layout, owner, nested, (LONG_PTR)owner) == 11);
    CHECK(IsWindowEnabled(owner) && GetFocus() == owner_child && GetActiveWindow() == owner);
    CHECK(GetForegroundWindow() == owner);
    CHECK(!EnableWindow(owner, 0));
    CHECK(!GetForegroundWindow());
    CHECK(DialogBoxIndirectParamW(instance, extended, owner, proc, (LONG_PTR)&modal) == 4321);
    CHECK(!IsWindowEnabled(owner) && EnableWindow(owner, 1));
    unsigned actions[] = {13, 27, 0};
    for (unsigned i = 0; i < 3; ++i) {
        action = actions[i];
        CHECK(SetTimer(0, 0, 20, dismiss));
        CHECK(MessageBoxW(owner, L"Choose", L"Dialog test", 1) == (action == 27 ? 2 : 1));
        CHECK(IsWindowEnabled(owner));
    }
    CHECK(DestroyWindow(owner));
    test_out("user_dialog ok\n");
    ExitProcess(0);
}
