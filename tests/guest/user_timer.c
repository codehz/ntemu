#include "user_window.h"

#define WM_TIMER 0x113
#define QS_TIMER 0x10
#define MWMO_INPUTAVAILABLE 4
#define THREAD_ONLY ((HANDLE)-1)
#define WINDOW_ID 0x100000042ULL

typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wp;
    LONG_PTR lp;
    DWORD time;
    int x, y;
    DWORD private_data;
} MSG;
typedef void (__stdcall *TIMERPROC)(HANDLE, unsigned, ULONG_PTR, DWORD);
__declspec(dllimport) ULONG_PTR SetTimer(HANDLE, ULONG_PTR, unsigned, TIMERPROC);
__declspec(dllimport) BOOL KillTimer(HANDLE, ULONG_PTR);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) DWORD MsgWaitForMultipleObjectsEx(DWORD, const HANDLE*, DWORD, DWORD, DWORD);
__declspec(dllimport) DWORD GetQueueStatus(unsigned);
__declspec(dllimport) BOOL PostMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL SetCursorPos(int, int);
__declspec(dllimport) DWORD GetMessagePos(void);

static const WORD name[] = L"NtemuTimer";
static HANDLE window;
static ULONG_PTR thread_id;
static unsigned callbacks, messages;

static void __stdcall tick(HANDLE hwnd, unsigned message, ULONG_PTR id, DWORD time) {
    CHECK(message == WM_TIMER && time);
    CHECK(hwnd == window && id == (hwnd ? WINDOW_ID : thread_id));
    ++callbacks;
    CHECK(KillTimer(hwnd, id));
}

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    if (message == WM_NCCREATE) return 1;
    if (message == WM_TIMER) {
        CHECK(hwnd == window && wp == WINDOW_ID && !lp);
        ++messages;
    }
    return 0;
}

static DWORD wait_timer(DWORD timeout, DWORD flags) {
    return MsgWaitForMultipleObjectsEx(0, 0, timeout, QS_TIMER, flags);
}

void mainCRTStartup(void) {
    MSG m;
    thread_id = SetTimer(0, 0, 60000, 0);
    ULONG_PTR other = SetTimer(0, 0, 60000, 0);
    CHECK(thread_id && other && other != thread_id);
    CHECK(KillTimer(0, other) && !KillTimer(0, other));
    CHECK(SetTimer(0, thread_id, 30, tick) == thread_id);
    CHECK(wait_timer(2000, 0) == WAIT_OBJECT_0);
    CHECK(GetQueueStatus(QS_TIMER) & (QS_TIMER << 16));
    CHECK(SetCursorPos(123, 456));
    CHECK(!PeekMessageW(&m, 0, WM_TIMER + 1, WM_TIMER + 1, 1));
    CHECK(PeekMessageW(&m, THREAD_ONLY, WM_TIMER, WM_TIMER, 0));
    CHECK(!m.hwnd && m.message == WM_TIMER && m.wp == thread_id && m.lp == (LONG_PTR)tick);
    CHECK(m.x == 123 && m.y == 456 && GetMessagePos() == (123 | (456 << 16)));
    CHECK(SetCursorPos(234, 345));
    DWORD time = m.time;
    Sleep(100);
    CHECK(wait_timer(0, 0) == WAIT_TIMEOUT);
    CHECK(wait_timer(0, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0);
    CHECK(PeekMessageW(&m, 0, WM_TIMER, WM_TIMER, 0) && time == m.time);
    CHECK(GetMessageW(&m, THREAD_ONLY, WM_TIMER, WM_TIMER) > 0 && time == m.time);
    CHECK(m.x == 123 && m.y == 456 && GetMessagePos() == (123 | (456 << 16)));
    CHECK(!callbacks);
    DispatchMessageW(&m);
    CHECK(callbacks == 1 && !KillTimer(0, thread_id));
    CHECK(!PeekMessageW(&m, 0, WM_TIMER, WM_TIMER, 1));

    register_class(name, proc);
    window = create_window(name, name, 0);
    HANDLE child = create_window(name, name, window);
    CHECK(PostMessageW(child, 0x100, 65, 0)); // Posted keys are not hardware input.
    CHECK(!PeekMessageW(&m, 0, 0, 0, (1 << 16) | 1));
    CHECK(!PeekMessageW(&m, THREAD_ONLY, 0, 0, 1));
    CHECK(PeekMessageW(&m, window, 0, 0, (8 << 16) | 1) && m.hwnd == child && m.wp == 65);
    CHECK(SetTimer(child, 9, 10, 0) == 9);
    CHECK(wait_timer(2000, 0) == WAIT_OBJECT_0);
    CHECK(PostMessageW(window, 0x8000, 0, 0));
    CHECK(PeekMessageW(&m, window, 0, 0, 1) && m.message == 0x8000);
    CHECK(PeekMessageW(&m, window, 0, 0, (QS_TIMER << 16) | 1) && m.hwnd == child && m.wp == 9);
    CHECK(m.x == 234 && m.y == 345 && GetMessagePos() == (234 | (345 << 16)));
    // An explicitly posted WM_TIMER is not a synthetic timer tick.
    CHECK(PostMessageW(window, WM_TIMER, 42, 0) && SetCursorPos(300, 200));
    CHECK(PeekMessageW(&m, window, WM_TIMER, WM_TIMER, 1) && m.wp == 42);
    CHECK(m.x == 234 && m.y == 345);
    CHECK(DestroyWindow(child));
    CHECK(SetTimer(window, WINDOW_ID, 60000, tick) == WINDOW_ID);
    CHECK(SetTimer(window, WINDOW_ID, 30, 0) == WINDOW_ID);
    CHECK(wait_timer(2000, 0) == WAIT_OBJECT_0);
    CHECK(!PeekMessageW(&m, THREAD_ONLY, WM_TIMER, WM_TIMER, 1));
    CHECK(PeekMessageW(&m, window, WM_TIMER, WM_TIMER, 1));
    DispatchMessageW(&m);
    CHECK(messages == 1 && callbacks == 1);
    CHECK(wait_timer(2000, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0);
    CHECK(SetTimer(window, WINDOW_ID, 60000, tick) == WINDOW_ID);
    CHECK(wait_timer(0, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT);
    CHECK(SetTimer(window, WINDOW_ID, 10, tick) == WINDOW_ID);
    CHECK(GetMessageW(&m, window, WM_TIMER, WM_TIMER) > 0);
    DispatchMessageW(&m);
    CHECK(messages == 1 && callbacks == 2);

    CHECK(SetTimer(window, 7, 10, 0) == 7);
    CHECK(SetTimer(window, 8, 50, 0) == 8);
    CHECK(wait_timer(2000, 0) == WAIT_OBJECT_0);
    CHECK(DestroyWindow(window));
    CHECK(wait_timer(100, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT);
    CHECK(!PeekMessageW(&m, 0, WM_TIMER, WM_TIMER, 1));
    CHECK(UnregisterClassW(name, instance));
    test_out("user_timer ok\n");
    ExitProcess(0);
}
