#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user_send: " #x "\n", __LINE__); } while (0)
#define HWND_MESSAGE ((HANDLE)-3)
#define WM_NCCREATE 0x81u
#define WP 0xfedcba9876543210ULL
#define LP (-0x123456789abcdefLL)
#define RESULT 0x12345678deadbeefLL

enum { LOCAL = 0x8001, POSTED, REMOTE, OUTER, BACK, INNER, STOP, NOTIFY, CALLBACK, BLOCKED, NESTED };
enum { ISMEX_SEND = 1, ISMEX_REPLIED = 8 };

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
__declspec(dllimport) LRESULT SendMessageTimeoutW(HANDLE, DWORD, ULONG_PTR, long long, DWORD, DWORD, ULONG_PTR*);
__declspec(dllimport) LRESULT SendMessageTimeoutA(HANDLE, DWORD, ULONG_PTR, long long, DWORD, DWORD, ULONG_PTR*);
__declspec(dllimport) DWORD GetLastError(void);
typedef void (__stdcall *SendCallback)(HANDLE, DWORD, ULONG_PTR, LRESULT);
__declspec(dllimport) BOOL SendMessageCallbackW(HANDLE, DWORD, ULONG_PTR, long long, SendCallback, ULONG_PTR);
__declspec(dllimport) BOOL SendNotifyMessageW(HANDLE, DWORD, ULONG_PTR, long long);
__declspec(dllimport) BOOL InSendMessage(void);
__declspec(dllimport) DWORD InSendMessageEx(void*);
__declspec(dllimport) BOOL ReplyMessage(LRESULT);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, long long);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) LRESULT DispatchMessageW(const MSG*);
__declspec(dllimport) DWORD MsgWaitForMultipleObjectsEx(DWORD, const HANDLE*, DWORD, DWORD, DWORD);

static const WORD class_name[] = L"NtemuUserSend";
static HANDLE instance, ready, caller, receiver, resumed;
static DWORD caller_id, receiver_id;
static unsigned local_calls, posted_calls, back_calls, remote_calls;
static BOOL sending;
static unsigned notifications, completions;

static void __stdcall complete(HANDLE hwnd, DWORD msg, ULONG_PTR data, LRESULT result) {
    CHECK(GetCurrentThreadId() == caller_id && !InSendMessageEx(0));
    CHECK(msg == CALLBACK && data == WP);
    CHECK(result == (completions == 2 ? 0 : -RESULT));
    CHECK(hwnd == (completions ? receiver : caller));
    ++completions;
}

static LRESULT __stdcall window_proc(HANDLE hwnd, DWORD msg, ULONG_PTR wp, long long lp) {
    switch (msg) {
    case WM_NCCREATE:
        return 1;
    case 0x112: // WM_SYSCOMMAND: the system-message thunk must also deliver zero results.
        CHECK(wp == 0xf012 && lp == LP);
        ++local_calls;
        return 0;
    case NESTED:
        CHECK(InSendMessageEx(0) == ISMEX_SEND);
        ++local_calls;
        return RESULT;
    case BLOCKED: // The sender must not service a nested send under SMTO_BLOCK.
        CHECK(SendMessageW(caller, NESTED, WP, LP) == RESULT);
        return RESULT;
    case NOTIFY:
    case CALLBACK:
        CHECK(wp == WP && lp == LP);
        CHECK(InSendMessageEx(0) == (hwnd == caller ? 0 : msg == NOTIFY ? 2 : 4));
        CHECK(!ReplyMessage(42));
        if (msg == NOTIFY) ++notifications;
        else CHECK(notifications == (hwnd == caller ? 1 : 2));
        return -RESULT;
    case LOCAL:
    case POSTED:
    case BACK:
        CHECK(GetCurrentThreadId() == caller_id && hwnd == caller);
        CHECK(wp == WP && lp == LP);
        CHECK(InSendMessageEx(0) == (msg == BACK ? ISMEX_SEND : 0));
        if (msg == LOCAL) ++local_calls;
        if (msg == POSTED) ++posted_calls;
        if (msg == BACK) {
            CHECK(sending);
            ++back_calls;
            // OUTER is still waiting for BACK on the receiver's thread.
            CHECK(SendMessageW(receiver, INNER, wp, lp) == -RESULT - 1);
            CHECK(InSendMessageEx(0) == ISMEX_SEND);
            CHECK(SetEvent(ready));
        }
        else CHECK(!ReplyMessage(42));
        return RESULT;
    case INNER:
        CHECK(GetCurrentThreadId() == receiver_id && hwnd == receiver);
        CHECK(InSendMessageEx(0) == ISMEX_SEND);
        CHECK(ReplyMessage(-RESULT - 1));
        CHECK(InSendMessageEx(0) == (ISMEX_SEND | ISMEX_REPLIED));
        CHECK(!ReplyMessage(42));
        // Only the released sender can signal this before the WndProc returns.
        CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
        return 42;
    case REMOTE:
    case OUTER:
        CHECK(GetCurrentThreadId() == receiver_id && hwnd == receiver);
        CHECK(wp == WP && lp == LP);
        CHECK(InSendMessage() && InSendMessageEx(0) == ISMEX_SEND);
        if (msg == REMOTE) {
            CHECK(++remote_calls == 1);
            return -RESULT;
        }
        CHECK(++remote_calls == 2);
        CHECK(SendMessageW(caller, BACK, wp, lp) == RESULT);
        CHECK(InSendMessageEx(0) == ISMEX_SEND);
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
    CHECK(WaitForSingleObject(resumed, 5000) == WAIT_OBJECT_0);
    MSG msg;
    for (;;) {
        CHECK(GetMessageW(&msg, 0, 0, 0) > 0);
        if (msg.hwnd == receiver && msg.message == STOP) break;
        DispatchMessageW(&msg);
    }
    CHECK(remote_calls == 2);
    CHECK(!InSendMessage() && !InSendMessageEx(0));
    CHECK(SetEvent(ready));
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 5000, 0x40, 4) == WAIT_OBJECT_0);
    CHECK(DestroyWindow(receiver));
    // The caller must be released by destruction, not by thread exit.
    CHECK(WaitForSingleObject(resumed, 5000) == WAIT_OBJECT_0);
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
    ULONG_PTR reply = 42;
    CHECK(SendMessageTimeoutW(caller, 0x112, 0xf012, LP, 0, INFINITE, &reply));
    CHECK(reply == 0 && local_calls == 2);
    CHECK(SendMessageTimeoutW(caller, 0x112, 0xf012, LP, 0, INFINITE, 0));
    CHECK(SendMessageTimeoutA(caller, LOCAL, WP, LP, 0, 0, &reply));
    CHECK(reply == RESULT && local_calls == 4);
    CHECK(SendNotifyMessageW(caller, NOTIFY, WP, LP) && notifications == 1);
    CHECK(SendMessageCallbackW(caller, CALLBACK, WP, LP, complete, WP) && completions == 1);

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
    resumed = CreateEventA(0, 0, 0, 0);
    CHECK(resumed);
    HANDLE thread = CreateThread(0, 0, worker, 0, 0, 0);
    CHECK(thread);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    CHECK(receiver_id != caller_id && receiver != caller);
    CHECK(!SendMessageTimeoutW(receiver, REMOTE, WP, LP, 1, 20, &reply));
    CHECK(GetLastError() == 1460 && !reply);
    // The receiver cannot pump until both async calls have returned.
    CHECK(SendNotifyMessageW(receiver, NOTIFY, WP, LP));
    CHECK(SendMessageCallbackW(receiver, CALLBACK, WP, LP, complete, WP));
    CHECK(notifications == 1 && completions == 1);
    CHECK(SetEvent(resumed));
    CHECK(MsgWaitForMultipleObjectsEx(0, 0, 5000, 0x40, 4) == WAIT_OBJECT_0);
    CHECK(completions == 1);
    CHECK(PostMessageW(caller, POSTED, WP, LP));
    CHECK(GetMessageW(&msg, caller, POSTED, POSTED) > 0 && msg.message == POSTED);
    CHECK(completions == 2 && notifications == 2);
    CHECK(SendMessageW(receiver, REMOTE, WP, LP) == -RESULT);

    CHECK(!SendMessageTimeoutW(receiver, BLOCKED, WP, LP, 1, 250, &reply));
    CHECK(GetLastError() == 1460 && !reply && local_calls == 4);
    CHECK(PostMessageW(caller, POSTED, WP, LP));
    CHECK(GetMessageW(&msg, caller, POSTED, POSTED) > 0 && msg.message == POSTED);
    CHECK(local_calls == 5);

    // Only the blocked sender can service BACK; the caller never pumps here.
    sending = 1;
    CHECK(SendMessageTimeoutW(receiver, OUTER, WP, LP, 0, 5000, &reply));
    sending = 0;
    CHECK(reply == RESULT + 1 && back_calls == 1);
    CHECK(!InSendMessage() && !InSendMessageEx(0));
    CHECK(!ReplyMessage(42));

    CHECK(PostMessageW(receiver, STOP, 0, 0));
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
    // Destruction must also release the pending sender's callback context.
    CHECK(SendMessageCallbackW(receiver, CALLBACK, WP, LP, complete, WP));
    CHECK(!SendMessageW(receiver, REMOTE, WP, LP));
    CHECK(PostMessageW(caller, POSTED, WP, LP));
    CHECK(GetMessageW(&msg, caller, POSTED, POSTED) > 0 && msg.message == POSTED);
    CHECK(completions == 3);
    CHECK(SetEvent(resumed));
    CHECK(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(thread));
    CHECK(CloseHandle(resumed));
    CHECK(CloseHandle(ready));
    CHECK(DestroyWindow(caller));
    CHECK(UnregisterClassW(class_name, instance));
    test_out("user_send ok\n");
    ExitProcess(0);
}
