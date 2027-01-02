#include "user_window.h"

typedef struct { BYTE flags; WORD key, cmd; } ACCEL;
typedef struct { HANDLE hwnd; DWORD message; ULONG_PTR wp; LONG_PTR lp; DWORD time; long x, y; DWORD priv; } MSG;
#define API __declspec(dllimport)
API HANDLE GetFocus(void);
API BOOL CreateCaret(HANDLE, HANDLE, int, int);
API BOOL DestroyCaret(void);
API BOOL SetCaretPos(int, int);
API BOOL GetCaretPos(long*);
API BOOL HideCaret(HANDLE);
API BOOL ShowCaret(HANDLE);
API DWORD GetCaretBlinkTime(void);
API BOOL SetCaretBlinkTime(DWORD);
typedef void (__stdcall *EventProc)(HANDLE, DWORD, HANDLE, long, long, DWORD, DWORD);
API HANDLE SetWinEventHook(DWORD, DWORD, HANDLE, EventProc, DWORD, DWORD, DWORD);
API BOOL UnhookWinEvent(HANDLE);
API BOOL IsWinEventHookInstalled(DWORD);
API void NotifyWinEvent(DWORD, HANDLE, long, long);
API DWORD GetCurrentThreadId(void);
API DWORD GetCurrentProcessId(void);
API DWORD GetTickCount(void);
API BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
API BOOL TranslateMessage(const MSG*);
API DWORD MsgWaitForMultipleObjectsEx(DWORD, const HANDLE*, DWORD, DWORD, DWORD);
API HANDLE SetFocus(HANDLE);
API HANDLE GetNextDlgTabItem(HANDLE, HANDLE, BOOL);
API BOOL IsDialogMessageW(HANDLE, MSG*);
API BOOL SetKeyboardState(BYTE*);
API short GetKeyState(int);
API short GetAsyncKeyState(int);
typedef struct { DWORD size, tick; } LASTINPUTINFO;
API BOOL GetLastInputInfo(LASTINPUTINFO*);
API HANDLE CreateAcceleratorTableW(ACCEL*, int);
API int CopyAcceleratorTableW(HANDLE, ACCEL*, int);
API BOOL DestroyAcceleratorTable(HANDLE);
API int TranslateAcceleratorW(HANDLE, HANDLE, MSG*);
API HANDLE LoadLibraryW(const WORD*);
API BOOL SetMenu(HANDLE, HANDLE);
API BOOL AppendMenuW(HANDLE, DWORD, ULONG_PTR, const WORD*);
API DWORD EnableMenuItem(HANDLE, DWORD, DWORD);
API DWORD CheckMenuItem(HANDLE, DWORD, DWORD);
API BOOL RemoveMenu(HANDLE, DWORD, DWORD);
typedef HANDLE (*CreateMenuFn)(void);
typedef BOOL (*DestroyMenuFn)(HANDLE);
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
API int WideCharToMultiByte(unsigned, DWORD, const WORD*, int, char*, int, const char*, BOOL*);
API DWORD GetClipboardSequenceNumber(void);
API int CountClipboardFormats(void);
API unsigned EnumClipboardFormats(unsigned);

enum { location_change = 0x800b };
static HANDLE hook, source;
static DWORD owner_tid, worker_tid, calls;
static unsigned renders, destroyed;

static void __stdcall location(HANDLE id, DWORD event, HANDLE hwnd, long object, long child, DWORD tid, DWORD time) {
    CHECK(id == hook && event == location_change && hwnd == source);
    CHECK(GetCurrentThreadId() == owner_tid);
    // The guest's shared tick page refreshes asynchronously to the server.
    long elapsed = (long)(GetTickCount() - time);
    CHECK(elapsed >= -32 && elapsed < 5000);
    if (!calls) {
        long pos[2];
        CHECK(tid == owner_tid && object == -8 && !child);
        CHECK(GetCaretPos(pos) && pos[0] == 5 && pos[1] == 7);
    } else {
        CHECK(tid == worker_tid && object == -4 && child == 42);
        CHECK(UnhookWinEvent(hook)); // also cancel the second queued notification
    }
    ++calls;
}

static DWORD __stdcall notify(void* unused) {
    (void)unused;
    worker_tid = GetCurrentThreadId();
    CHECK(!UnhookWinEvent(hook));
    NotifyWinEvent(location_change, source, -4, 42);
    NotifyWinEvent(location_change, source, -4, 43);
    return 0;
}

static void caret_events(HANDLE hwnd) {
    MSG msg;
    source = hwnd;
    owner_tid = GetCurrentThreadId();
    DWORD pid = GetCurrentProcessId();
    hook = SetWinEventHook(location_change, location_change, 0, location, pid, 0, 0);
    CHECK(hook && IsWinEventHookInstalled(location_change));
    HANDLE skip = SetWinEventHook(location_change, location_change, 0, location, pid, owner_tid, 1);
    HANDLE other = SetWinEventHook(location_change, location_change, 0, location, pid + 1, 0, 0);
    CHECK(skip && other && SetCaretPos(5, 7) && SetCaretPos(5, 7));
    CHECK(!calls && !PeekMessageW(&msg, 0, 0x8000, 0x8000, 0) && calls == 1);
    CHECK(UnhookWinEvent(other) && UnhookWinEvent(skip));
    HANDLE thread = CreateThread(0, 0, notify, 0, 0, 0);
    CHECK(thread && WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0 && CloseHandle(thread));
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 1000, 0x4ff, 4) == WAIT_OBJECT_0);
    CHECK(!PeekMessageW(&msg, 0, 0x8000, 0x8000, 1) && calls == 2);
    CHECK(!UnhookWinEvent(hook) && !IsWinEventHookInstalled(location_change));
}

static void check_narrow(unsigned format, unsigned cp, const WORD* text) {
    char expected[32];
    int count = WideCharToMultiByte(cp, 0, text, -1, expected, sizeof(expected), 0, 0);
    CHECK(count > 0);
    HANDLE data = GetClipboardData(format);
    CHECK(data && GetClipboardData(format) == data);
    const char* actual = GlobalLock(data);
    CHECK(actual);
    for (int i = 0; i < count; ++i) CHECK(actual[i] == expected[i]);
    GlobalUnlock(data);
}

static void check_synthesized(void) {
    DWORD sequence = GetClipboardSequenceNumber();
    CHECK(CountClipboardFormats() == 3);
    CHECK(EnumClipboardFormats(0) == 13 && EnumClipboardFormats(13) == 1);
    CHECK(EnumClipboardFormats(1) == 7 && !EnumClipboardFormats(7));
    check_narrow(1, 0, L"X\x4e2d");
    check_narrow(7, 1, L"X\x4e2d");
    CHECK(GetClipboardSequenceNumber() == sequence);
}

static HANDLE focused;
static ULONG_PTR command;
static HANDLE disable_on_init;
static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == WM_NCCREATE) return 1;
    if (msg == 0x307) ++destroyed;
    if (msg == 0x305) { // WM_RENDERFORMAT: the reader already has the clipboard open
        CHECK(wp == 13 && !renders++);
        HANDLE mem = GlobalAlloc(2, 4);
        WORD* text = GlobalLock(mem);
        CHECK(text);
        text[0] = 'R'; text[1] = 0;
        GlobalUnlock(mem);
        CHECK(SetClipboardData(13, mem));
    }
    if (msg == 7) focused = hwnd;
    if (msg == 8) focused = 0;
    if (msg == 0x117 && disable_on_init && (HANDLE)wp == disable_on_init) {
        CHECK(EnableMenuItem(disable_on_init, 42, 1) == 0);
        disable_on_init = 0;
    }
    if (msg == 0x111 && !lp) command = wp;
    return 0;
}

API char* GetCommandLineA(void);

static void translate_keys(HANDLE frame) {
    BOOL (*translate)(const MSG*, DWORD) = GetProcAddress(GetModuleHandleA("user32.dll"), "TranslateMessageEx");
    MSG msg = {frame, 0x100, 0x25, 1}; // VK_LEFT
    CHECK(translate && TranslateMessage(&msg) && !translate(&msg, 2));
    msg.message = 0x101;
    CHECK(TranslateMessage(&msg) && !translate(&msg, 2));
    msg.message = 0x104;
    msg.wp = 0x79; // F10
    CHECK(TranslateMessage(&msg) && !translate(&msg, 2));
    msg.wp = ' ';
    msg.lp = 0x20390001;
    CHECK(translate(&msg, 2));
    CHECK(PeekMessageW(&msg, frame, 0x106, 0x106, 1) && msg.wp == ' ' && msg.lp == 0x20390001);
    CHECK(!PeekMessageW(&msg, frame, 0x106, 0x106, 1));
}

static void menu_shortcuts(HANDLE frame, HANDLE table, MSG* msg) {
    HANDLE user = LoadLibraryW(L"user32.dll");
    CreateMenuFn create = (CreateMenuFn)GetProcAddress(user, "CreateMenu");
    CreateMenuFn popup = (CreateMenuFn)GetProcAddress(user, "CreatePopupMenu");
    DestroyMenuFn destroy = (DestroyMenuFn)GetProcAddress(user, "DestroyMenu");
    CHECK(create && popup && destroy);
    HANDLE bar = create(), file = popup(), nested = popup();
    CHECK(bar && file && nested);
    CHECK(AppendMenuW(bar, 0x10, (ULONG_PTR)file, L"File"));
    CHECK(AppendMenuW(file, 0x10, (ULONG_PTR)nested, L"More"));
    CHECK(AppendMenuW(nested, 0, 42, L"Save"));
    CHECK(SetMenu(frame, bar));
    command = 0;
    CHECK(CheckMenuItem(bar, 42, 8) == 0);
    CHECK(EnableMenuItem(bar, 42, 2) == 0);
    CHECK(TranslateAcceleratorW(frame, table, msg) && !command);
    CHECK(EnableMenuItem(nested, 0, 0x400) == 2);
    CHECK(TranslateAcceleratorW(frame, table, msg) && command == 0x1002a);
    command = 0;
    CHECK(EnableMenuItem(file, 0, 0x401) == 0);
    CHECK(TranslateAcceleratorW(frame, table, msg) && !command);
    CHECK(EnableMenuItem(file, 0, 0x400) == 1);
    disable_on_init = nested;
    CHECK(TranslateAcceleratorW(frame, table, msg) && !command && !disable_on_init);
    CHECK(CheckMenuItem(nested, 0, 0x400) == 8);
    CHECK(TranslateAcceleratorW(frame, table, msg) && !command);
    CHECK(RemoveMenu(bar, 42, 0));
    CHECK(TranslateAcceleratorW(frame, table, msg) && command == 0x1002a);
    CHECK(SetMenu(frame, 0) && destroy(bar));
}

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
        check_synthesized();
        CHECK(CloseClipboard());
        ExitProcess(0);
    }
    const WORD* cls = L"Shortcut";
    register_class(cls, proc);
    HANDLE frame = create_window(cls, L"frame", 0);
    translate_keys(frame);
    DWORD style = WS_CHILD | 0x10010000;
    HANDLE a = CreateWindowExW(0, cls, L"a", style, 0, 0, 20, 20, frame, (HANDLE)1, instance, 0);
    HANDLE b = CreateWindowExW(0, cls, L"b", style, 20, 0, 20, 20, frame, (HANDLE)2, instance, 0);
    CHECK(a && b);
    SetFocus(a);
    CHECK(GetFocus() == a && focused == a);
    long point[2];
    DWORD blink = GetCaretBlinkTime();
    CHECK(SetCaretBlinkTime(375) && GetCaretBlinkTime() == 375 && SetCaretBlinkTime(blink));
    CHECK(CreateCaret(a, 0, 1, 12) && SetCaretPos(-3, 7));
    CHECK(GetCaretPos(point) && point[0] == -3 && point[1] == 7);
    caret_events(a);
    CHECK(!ShowCaret(b) && ShowCaret(a) && HideCaret(0) && ShowCaret(0));
    CHECK(CreateCaret(b, 0, 2, 10) && !ShowCaret(a) && ShowCaret(b));
    CHECK(DestroyCaret() && !SetCaretPos(2, 3));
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
    LASTINPUTINFO before = {sizeof(before)}, after = {sizeof(after)};
    CHECK(GetLastInputInfo(&before));
    CHECK(SetKeyboardState(state));
    CHECK(!(GetKeyState(17) & 0x8000) && !(GetAsyncKeyState(17) & 0x8000));
    CHECK(!TranslateAcceleratorW(frame, table, &msg) && !command);
    state[17] = 128;
    CHECK(SetKeyboardState(state));
    CHECK(GetKeyState(17) & 0x8000);
    CHECK(GetLastInputInfo(&after) && after.tick == before.tick);
    CHECK(TranslateAcceleratorW(frame, table, &msg) && command == 0x1002a);
    menu_shortcuts(frame, table, &msg);
    state[17] = 0;
    CHECK(SetKeyboardState(state) && DestroyAcceleratorTable(table));
    CHECK(!(GetKeyState(17) & 0x8000) && !(GetAsyncKeyState(17) & 0x8000));
    HANDLE mem = GlobalAlloc(2, 6);
    WORD* text = GlobalLock(mem);
    CHECK(text);
    text[0] = 'X'; text[1] = 0x4e2d; text[2] = 0;
    GlobalUnlock(mem);
    CHECK(OpenClipboard(frame) && EmptyClipboard());
    CHECK(GetClipboardOwner() == frame);
    CHECK(SetClipboardData(13, mem));
    CHECK(CloseClipboard() && IsClipboardFormatAvailable(13));
    CHECK(IsClipboardFormatAvailable(1) && IsClipboardFormatAvailable(7));
    read_in_child();
    CHECK(OpenClipboard(frame));
    mem = GetClipboardData(13);
    CHECK(mem && same_text(GlobalLock(mem), L"X\x4e2d"));
    GlobalUnlock(mem);
    check_synthesized();
    HANDLE explicit_text = GlobalAlloc(2, 2);
    char* bytes = GlobalLock(explicit_text);
    CHECK(bytes);
    bytes[0] = 'A'; bytes[1] = 0;
    GlobalUnlock(explicit_text);
    CHECK(SetClipboardData(1, explicit_text));
    mem = GlobalAlloc(2, 4);
    text = GlobalLock(mem);
    CHECK(text);
    text[0] = 'B'; text[1] = 0;
    GlobalUnlock(mem);
    CHECK(SetClipboardData(13, mem));
    check_narrow(1, 0, L"A");
    check_narrow(7, 1, L"B");
    CHECK(CountClipboardFormats() == 3);
    CHECK(EmptyClipboard() && destroyed == 1 && CloseClipboard());
    CHECK(!IsClipboardFormatAvailable(13));
    CHECK(!IsClipboardFormatAvailable(1) && !IsClipboardFormatAvailable(7));
    CHECK(OpenClipboard(frame) && EmptyClipboard());
    SetClipboardData(13, 0);
    CHECK(CloseClipboard() && IsClipboardFormatAvailable(13) && !renders);
    CHECK(OpenClipboard(0));
    check_narrow(1, 0, L"R");
    mem = GetClipboardData(13);
    CHECK(mem && same_text(GlobalLock(mem), L"R") && renders == 1);
    GlobalUnlock(mem);
    destroyed = 0;
    CHECK(EmptyClipboard() && destroyed == 1 && CloseClipboard());
    CHECK(DestroyWindow(frame));
    test_out("user_shortcut ok\n");
    ExitProcess(0);
}
