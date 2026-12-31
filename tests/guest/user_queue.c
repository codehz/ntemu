#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user queue: " #x "\n", __LINE__); } while (0)
#define ERROR_INVALID_THREAD_ID 1444u
#define WM_QUIT 0x12u
#define FIRST 0x8001u
#define SECOND 0x8002u
#define PM_NOREMOVE 0u
#define PM_REMOVE 1u
#define QS_POSTMESSAGE 8u
#define MWMO_WAITALL 1u
#define MWMO_INPUTAVAILABLE 4u

typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wParam;
    long long lParam;
    DWORD time;
    long x, y;
    DWORD private_data;
} MSG;

__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) void SetLastError(DWORD);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) BOOL PostThreadMessageW(DWORD, DWORD, ULONG_PTR, long long);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) void PostQuitMessage(int);
__declspec(dllimport) DWORD MsgWaitForMultipleObjectsEx(DWORD, const HANDLE*, DWORD, DWORD, DWORD);
__declspec(dllimport) DWORD GetQueueStatus(DWORD);
__declspec(dllimport) DWORD GetMessageTime(void);
__declspec(dllimport) DWORD GetMessagePos(void);
__declspec(dllimport) BOOL SetCursorPos(int, int);
__declspec(dllimport) BOOL WaitMessage(void);
__declspec(dllimport) DWORD QueueUserAPC(void (__stdcall *)(ULONG_PTR), HANDLE, ULONG_PTR);
__declspec(dllimport) char* GetCommandLineA(void);

static volatile ULONG_PTR delivered;
static void __stdcall apc(ULONG_PTR value) { delivered = value; }

static HANDLE start, ready;

typedef long long (*Filter)(int, ULONG_PTR, MSG*);
__declspec(dllimport) HANDLE SetWindowsHookExW(int, Filter, HANDLE, DWORD);
__declspec(dllimport) BOOL UnhookWindowsHookEx(HANDLE);
__declspec(dllimport) BOOL CallMsgFilterW(MSG*, int);
__declspec(dllimport) long long CallNextHookEx(HANDLE, int, ULONG_PTR, MSG*);
static HANDLE newest;
static long long first_filter(int code, ULONG_PTR wp, MSG* msg) {
    return code == 0 && !wp && msg->message == FIRST && msg->wParam == 19;
}
static long long last_filter(int code, ULONG_PTR wp, MSG* msg) {
    CHECK(UnhookWindowsHookEx(newest));
    msg->wParam = 19;
    return CallNextHookEx(0, code, wp, msg);
}
static void check_filters(void) {
    MSG msg = {0, FIRST, 7};
    HANDLE first = SetWindowsHookExW(-1, first_filter, 0, GetCurrentThreadId());
    newest = SetWindowsHookExW(-1, last_filter, 0, GetCurrentThreadId());
    CHECK(first && newest && CallMsgFilterW(&msg, 0));
    CHECK(msg.wParam == 7 && !CallMsgFilterW(&msg, 0));
    CHECK(UnhookWindowsHookEx(first));
    msg.wParam = 19;
    CHECK(!CallMsgFilterW(&msg, 0));
}

typedef BOOL (*Receive)(MSG*, HANDLE, DWORD, DWORD, DWORD, BOOL);
typedef BOOL (*Wait)(DWORD, DWORD);
typedef struct { ULONG_PTR size; Receive receive; Wait wait; void* extra[2]; } Pump;
typedef BOOL (*RegisterPump)(BOOL (*)(BOOL, Pump*));
static Receive real_receive;
static DWORD peeks, gets, waits;

static BOOL pump_receive(MSG* msg, HANDLE hwnd, DWORD lo, DWORD hi, DWORD flags, BOOL get) {
    if (get) ++gets; else ++peeks;
    BOOL result = real_receive(msg, hwnd, lo, hi, flags, get);
    if (result > 0 && msg->message == FIRST) msg->wParam += 10;
    return result;
}

static BOOL pump_wait(DWORD mask, DWORD timeout) {
    ++waits;
    return PostThreadMessageW(GetCurrentThreadId(), FIRST, 32, 0);
}

static BOOL install(BOOL remove, Pump* pump) {
    if (!remove) {
        CHECK(pump && pump->size == sizeof(*pump) && pump->receive);
        real_receive = pump->receive;
        pump->receive = pump_receive;
        pump->wait = pump_wait;
    }
    return 1;
}

static void check_pump(void) {
    HANDLE user = GetModuleHandleA("user32.dll");
    RegisterPump add = (RegisterPump)GetProcAddress(user, "RegisterMessagePumpHook");
    RegisterPump remove = (RegisterPump)GetProcAddress(user, "UnregisterMessagePumpHook");
    MSG msg;
    CHECK(add && remove && add(install) && add(install));
    CHECK(WaitMessage() && waits == 1);
    CHECK(PeekMessageW(&msg, 0, FIRST, FIRST, PM_NOREMOVE) && msg.wParam == 42 && peeks == 1);
    CHECK(remove(install));
    CHECK(GetMessageW(&msg, 0, FIRST, FIRST) > 0 && msg.wParam == 42 && gets == 1);
    PostQuitMessage(19);
    CHECK(!GetMessageW(&msg, 0, 0, 0) && msg.message == WM_QUIT && msg.wParam == 19);
    CHECK(remove(install));
    CHECK(PostThreadMessageW(GetCurrentThreadId(), FIRST, 32, 0));
    CHECK(PeekMessageW(&msg, 0, FIRST, FIRST, PM_REMOVE) && msg.wParam == 32 && peeks == 1);
}

static void check_waits(void) {
    DWORD id = GetCurrentThreadId();
    MSG msg;
    HANDLE event = CreateEventA(0, 0, 0, 0);
    CHECK(event);
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 30, QS_POSTMESSAGE, 0) == WAIT_TIMEOUT);
    CHECK(QueueUserAPC(apc, (HANDLE)-2, 55));
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 1000, QS_POSTMESSAGE, 2) == 0xc0 && delivered == 55);
    CHECK(SetCursorPos(137, 92));
    CHECK(PostThreadMessageW(id, FIRST, 11, 0));
    CHECK(SetCursorPos(213, 170));
    CHECK(MsgWaitForMultipleObjectsEx(1, &event, 1000, QS_POSTMESSAGE, 0) == WAIT_OBJECT_0 + 1);
    CHECK(PeekMessageW(&msg, 0, 0, 0, PM_NOREMOVE) && msg.message == FIRST);
    CHECK(GetMessageTime() == msg.time);
    CHECK(msg.x == 137 && msg.y == 92 && GetMessagePos() == (137 | (92 << 16)));
    // Seen input remains queued, but is no longer a new wakeup.
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 0, QS_POSTMESSAGE, 0) == WAIT_TIMEOUT);
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0);
    CHECK(PeekMessageW(&msg, 0, 0, 0, PM_REMOVE) && msg.wParam == 11);
    CHECK(msg.x == 137 && msg.y == 92);
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT);

    CHECK(SetEvent(event));
    CHECK(MsgWaitForMultipleObjectsEx(1, &event, 0, QS_POSTMESSAGE, 0) == WAIT_OBJECT_0);
    DWORD all = MWMO_WAITALL | MWMO_INPUTAVAILABLE;
    CHECK(SetEvent(event));
    CHECK(MsgWaitForMultipleObjectsEx(1, &event, 0, QS_POSTMESSAGE, all) == WAIT_TIMEOUT);
    // An incomplete wait-all must not consume the auto-reset event.
    CHECK(WaitForSingleObject(event, 0) == WAIT_OBJECT_0);
    CHECK(PostThreadMessageW(id, SECOND, 22, 0));
    CHECK(MsgWaitForMultipleObjectsEx(1, &event, 0, QS_POSTMESSAGE, all) == WAIT_TIMEOUT);
    CHECK(SetEvent(event));
    CHECK(MsgWaitForMultipleObjectsEx(1, &event, 1000, QS_POSTMESSAGE, all) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(event, 0) == WAIT_TIMEOUT);
    CHECK(PeekMessageW(&msg, 0, 0, 0, PM_REMOVE) && msg.message == SECOND && msg.wParam == 22);
    CHECK(PostThreadMessageW(id, FIRST, 0, 0));
    CHECK(WaitMessage());
    CHECK(GetQueueStatus(QS_POSTMESSAGE) == (QS_POSTMESSAGE << 16 | QS_POSTMESSAGE));
    CHECK(GetQueueStatus(QS_POSTMESSAGE) == (QS_POSTMESSAGE << 16));
    CHECK(PeekMessageW(&msg, 0, 0, 0, PM_REMOVE));
    CHECK(!GetQueueStatus(QS_POSTMESSAGE));
    CHECK(CloseHandle(event));
}

static DWORD __stdcall receiver(void* unused) {
    (void)unused;
    MSG msg;
    CHECK(WaitForSingleObject(start, 5000) == WAIT_OBJECT_0);
    CHECK(!PeekMessageW(&msg, 0, 0, 0, PM_NOREMOVE));
    CHECK(SetEvent(ready));
    // FIRST must remain pending while GetMessage waits for SECOND.
    CHECK(GetMessageW(&msg, 0, SECOND, SECOND) > 0);
    CHECK(!msg.hwnd && msg.message == SECOND && msg.wParam == 0x123456789ULL && msg.lParam == -0x100000001LL);
    CHECK(!PeekMessageW(&msg, 0, SECOND, SECOND, PM_REMOVE));
    CHECK(PeekMessageW(&msg, 0, FIRST, FIRST, PM_NOREMOVE));
    CHECK(!msg.hwnd && msg.message == FIRST && msg.wParam == 7 && msg.lParam == -9);
    CHECK(PeekMessageW(&msg, 0, 0, 0, PM_REMOVE) && msg.message == FIRST);
    CHECK(!PeekMessageW(&msg, 0, 0, 0, PM_REMOVE));
    check_waits();

    PostQuitMessage(73);
    CHECK(PeekMessageW(&msg, 0, FIRST, SECOND, PM_NOREMOVE));
    CHECK(msg.message == WM_QUIT && msg.wParam == 73);
    CHECK(GetMessageW(&msg, 0, FIRST, SECOND) == 0);
    CHECK(msg.message == WM_QUIT && msg.wParam == 73);
    CHECK(!PeekMessageW(&msg, 0, 0, 0, PM_REMOVE));
    return 0;
}

static void check_no_queue(DWORD id) {
    SetLastError(0);
    CHECK(!PostThreadMessageW(id, FIRST, 0, 0));
    CHECK(GetLastError() == ERROR_INVALID_THREAD_ID);
}

static void cross_process(void) {
    char* line = GetCommandLineA();
    if (*line == '#') {
        DWORD tid = 0;
        while (*++line) tid = tid * 10 + (*line - '0');
        CHECK(PostThreadMessageW(tid, SECOND, 77, -1));
        ExitProcess(0);
    }
    MSG msg;
    CHECK(!PeekMessageW(&msg, 0, 0, 0, PM_NOREMOVE));
    char path[600], cmd[12] = {0};
    char* p = cmd + 11;
    DWORD tid = GetCurrentThreadId();
    do { *--p = '0' + tid % 10; } while ((tid /= 10));
    *--p = '#';
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    CHECK(GetModuleFileNameA(0, path, sizeof(path)));
    CHECK(CreateProcessA(path, p, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CHECK(PeekMessageW(&msg, (HANDLE)-1, 0, 0, PM_REMOVE));
    CHECK(msg.message == SECOND && msg.wParam == 77 && msg.lParam == -1);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
}

void mainCRTStartup(void) {
    cross_process();
    DWORD id;
    start = CreateEventA(0, 0, 0, 0);
    ready = CreateEventA(0, 0, 0, 0);
    CHECK(start && ready);
    HANDLE thread = CreateThread(0, 0, receiver, 0, 0, &id);
    CHECK(thread);
    check_no_queue(id);
    CHECK(SetEvent(start));
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
    CHECK(PostThreadMessageW(id, FIRST, 7, -9));
    CHECK(WaitForSingleObject(thread, 50) == WAIT_TIMEOUT);
    CHECK(PostThreadMessageW(id, SECOND, 0x123456789ULL, -0x100000001LL));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    check_no_queue(id);
    CHECK(CloseHandle(thread));
    CHECK(CloseHandle(ready));
    CHECK(CloseHandle(start));
    check_pump();
    check_filters();
    test_out("user queue ok\n");
    ExitProcess(0);
}
