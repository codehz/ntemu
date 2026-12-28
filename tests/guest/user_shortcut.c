#include "user_window.h"

typedef struct { BYTE flags; WORD key, cmd; } ACCEL;
typedef struct { HANDLE hwnd; DWORD message; ULONG_PTR wp; LONG_PTR lp; DWORD time; long x, y; DWORD priv; } MSG;
#define API __declspec(dllimport)
API HANDLE GetFocus(void);
API HANDLE SetFocus(HANDLE);
API HANDLE GetNextDlgTabItem(HANDLE, HANDLE, BOOL);
API BOOL IsDialogMessageW(HANDLE, MSG*);
API BOOL SetKeyboardState(BYTE*);
API HANDLE CreateAcceleratorTableW(ACCEL*, int);
API int CopyAcceleratorTableW(HANDLE, ACCEL*, int);
API BOOL DestroyAcceleratorTable(HANDLE);
API int TranslateAcceleratorW(HANDLE, HANDLE, MSG*);
API HANDLE GlobalAlloc(unsigned, ULONG_PTR);
API void* GlobalLock(HANDLE);
API BOOL GlobalUnlock(HANDLE);
API BOOL OpenClipboard(HANDLE);
API BOOL EmptyClipboard(void);
API BOOL CloseClipboard(void);
API HANDLE SetClipboardData(unsigned, HANDLE);
API HANDLE GetClipboardData(unsigned);
API BOOL IsClipboardFormatAvailable(unsigned);
API HANDLE GetClipboardOwner(void);

static HANDLE focused;
static ULONG_PTR command;
static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == WM_NCCREATE) return 1;
    if (msg == 7) focused = hwnd;
    if (msg == 8) focused = 0;
    if (msg == 0x111 && !lp) command = wp;
    return 0;
}

API char* GetCommandLineA(void);

static void read_in_child(void) {
    struct STARTUPINFOA si = {0};
    struct PROCESS_INFORMATION pi;
    char path[512], args[] = "reader";
    DWORD code;
    si.cb = sizeof(si);
    CHECK(GetModuleFileNameA(0, path, sizeof(path)));
    CHECK(CreateProcessA(path, args, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && !code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

void mainCRTStartup(void) {
    if (GetCommandLineA()[0] == 'r' && test_strlen(GetCommandLineA()) == 6) {
        CHECK(OpenClipboard(0));
        HANDLE data = GetClipboardData(13);
        CHECK(data && same_text(GlobalLock(data), L"X\x4e2d"));
        GlobalUnlock(data);
        CHECK(CloseClipboard());
        ExitProcess(0);
    }
    const WORD* cls = L"Shortcut";
    register_class(cls, proc);
    HANDLE frame = create_window(cls, L"frame", 0);
    DWORD style = WS_CHILD | 0x10010000;
    HANDLE a = CreateWindowExW(0, cls, L"a", style, 0, 0, 20, 20, frame, (HANDLE)1, instance, 0);
    HANDLE b = CreateWindowExW(0, cls, L"b", style, 20, 0, 20, 20, frame, (HANDLE)2, instance, 0);
    CHECK(a && b);
    SetFocus(a);
    CHECK(GetFocus() == a && focused == a);
    CHECK(SetFocus(b) == a && focused == b);
    CHECK(GetNextDlgTabItem(frame, b, 0) == a);
    MSG msg = {b, 0x100, 9, 1};
    CHECK(IsDialogMessageW(frame, &msg) && GetFocus() == a);
    ACCEL accel = {9, 'S', 42}, copy;
    HANDLE table = CreateAcceleratorTableW(&accel, 1);
    CHECK(table && CopyAcceleratorTableW(table, &copy, 1) == 1);
    CHECK(copy.key == 'S' && copy.cmd == 42 && copy.flags == 9);
    msg.hwnd = a;
    msg.wp = 'S';
    BYTE state[256] = {0};
    CHECK(SetKeyboardState(state));
    CHECK(!TranslateAcceleratorW(frame, table, &msg) && !command);
    state[17] = 128;
    CHECK(SetKeyboardState(state));
    CHECK(TranslateAcceleratorW(frame, table, &msg) && command == 0x1002a);
    state[17] = 0;
    CHECK(SetKeyboardState(state) && DestroyAcceleratorTable(table));
    HANDLE mem = GlobalAlloc(2, 6);
    WORD* text = GlobalLock(mem);
    CHECK(text);
    text[0] = 'X'; text[1] = 0x4e2d; text[2] = 0;
    GlobalUnlock(mem);
    CHECK(OpenClipboard(frame) && EmptyClipboard());
    CHECK(GetClipboardOwner() == frame);
    CHECK(SetClipboardData(13, mem));
    CHECK(CloseClipboard() && IsClipboardFormatAvailable(13));
    read_in_child();
    CHECK(OpenClipboard(frame));
    mem = GetClipboardData(13);
    CHECK(mem && same_text(GlobalLock(mem), L"X\x4e2d"));
    GlobalUnlock(mem);
    CHECK(EmptyClipboard() && CloseClipboard());
    CHECK(!IsClipboardFormatAvailable(13));
    CHECK(DestroyWindow(frame));
    test_out("user_shortcut ok\n");
    ExitProcess(0);
}
