#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user_send: " #x "\n", __LINE__); } while (0)
#define HWND_MESSAGE ((HANDLE)-3)
#define WM_NCCREATE 0x81u
#define WP 0xfedcba9876543210ULL
#define LP (-0x123456789abcdefLL)
#define RESULT 0x12345678deadbeefLL

enum { LOCAL = 0x8001, POSTED, REMOTE, OUTER, BACK, STOP };

typedef long long LRESULT;
typedef struct {
    DWORD size, style;
    LRESULT (__stdcall *proc)(HANDLE, DWORD, ULONG_PTR, long long);
    int class_extra, window_extra;
    HANDLE instance, icon, cursor, background;
    const WORD *menu, *name;
    HANDLE small_icon;
} WNDCLASSEXW;

typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wParam;
    long long lParam;
    DWORD time;
    long x, y;
    DWORD private_data;
} MSG;

__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) WORD RegisterClassExW(const WNDCLASSEXW*);
__declspec(dllimport) BOOL UnregisterClassW(const WORD*, HANDLE);
__declspec(dllimport) HANDLE CreateWindowExW(DWORD, const WORD*, const WORD*, DWORD, int, int, int, int,
                                              HANDLE, HANDLE, HANDLE, void*);
__declspec(dllimport) BOOL DestroyWindow(HANDLE);
__declspec(dllimport) LRESULT DefWindowProcW(HANDLE, DWORD, ULONG_PTR, long long);
__declspec(dllimport) LRESULT SendMessageW(HANDLE, DWORD, ULONG_PTR, long long);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, long long);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) LRESULT DispatchMessageW(const MSG*);

static const WORD class_name[] = L"NtemuUserSend";
static HANDLE instance, ready, caller, receiver;
static DWORD caller_id, receiver_id;
static unsigned local_calls, posted_calls, back_calls, remote_calls;
static BOOL sending;

static LRESULT __stdcall window_proc(HANDLE hwnd, DWORD msg, ULONG_PTR wp, long long lp) {
    switch (msg) {
    case WM_NCCREATE:
        return 1;
    case LOCAL:
    case POSTED:
    case BACK:
        CHECK(GetCurrentThreadId() == caller_id && hwnd == caller);
        CHECK(wp == WP && lp == LP);
        if (msg == LOCAL) ++local_calls;
        if (msg == POSTED) ++posted_calls;
        if (msg == BACK) {
            CHECK(sending);
            ++back_calls;
        }
        return RESULT;
    case REMOTE:
    case OUTER:
        CHECK(GetCurrentThreadId() == receiver_id && hwnd == receiver);
        CHECK(wp == WP && lp == LP);
        if (msg == REMOTE) {
            CHECK(++remote_calls == 1);
            return -RESULT;
        }
        CHECK(++remote_calls == 2);
        CHECK(SendMessageW(caller, BACK, wp, lp) == RESULT);
        return RESULT + 1;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

static HANDLE create_window(void) {
    HANDLE hwnd = CreateWindowExW(0, class_name, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, 0, instance, 0);
    CHECK(hwnd != 0);
    return hwnd;
}

static DWORD __stdcall worker(void* unused) {
    (void)unused;
    receiver_id = GetCurrentThreadId();
    receiver = create_window();
    CHECK(SetEvent(ready));
    MSG msg;
    for (;;) {
        CHECK(GetMessageW(&msg, 0, 0, 0) > 0);
        if (msg.hwnd == receiver && msg.message == STOP) break;
        DispatchMessageW(&msg);
    }
    CHECK(remote_calls == 2);
    CHECK(DestroyWindow(receiver));
    return 0;
}

void mainCRTStartup(void) {
    caller_id = GetCurrentThreadId();
    instance = GetModuleHandleA(0);
    WNDCLASSEXW wc = { .size = sizeof(wc), .proc = window_proc, .instance = instance, .name = class_name };
    CHECK(RegisterClassExW(&wc));
    caller = create_window();
    CHECK(SendMessageW(caller, LOCAL, WP, LP) == RESULT);
    CHECK(local_calls == 1);

    CHECK(PostMessageW(caller, POSTED, WP, LP));
    CHECK(posted_calls == 0);
    MSG msg;
    CHECK(GetMessageW(&msg, caller, POSTED, POSTED) > 0);
    CHECK(msg.hwnd == caller && msg.message == POSTED && msg.wParam == WP && msg.lParam == LP);
    CHECK(posted_calls == 0);
    CHECK(DispatchMessageW(&msg) == RESULT);
    CHECK(posted_calls == 1);

    ready = CreateEventA(0, 0, 0, 0);
    CHECK(ready);
    HANDLE thread = CreateThread(0, 0, worker, 0, 0, 0);
    CHECK(thread);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    CHECK(receiver_id != caller_id && receiver != caller);
    CHECK(SendMessageW(receiver, REMOTE, WP, LP) == -RESULT);

    // Only the blocked SendMessageW can service BACK; the caller never pumps here.
    sending = 1;
    LRESULT result = SendMessageW(receiver, OUTER, WP, LP);
    sending = 0;
    CHECK(result == RESULT + 1 && back_calls == 1);

    CHECK(PostMessageW(receiver, STOP, 0, 0));
    CHECK(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(thread));
    CHECK(CloseHandle(ready));
    CHECK(DestroyWindow(caller));
    CHECK(UnregisterClassW(class_name, instance));
    test_out("user_send ok\n");
    ExitProcess(0);
}
