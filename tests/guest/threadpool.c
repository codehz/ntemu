#include "win.h"

typedef void (__stdcall *WorkCallback)(void*, void*, HANDLE);
typedef void (__stdcall *WaitCallback)(void*, void*, HANDLE, DWORD);
__declspec(dllimport) HANDLE __stdcall CreateThreadpoolWork(WorkCallback, void*, void*);
__declspec(dllimport) void __stdcall SubmitThreadpoolWork(HANDLE);
__declspec(dllimport) void __stdcall WaitForThreadpoolWorkCallbacks(HANDLE, BOOL);
__declspec(dllimport) void __stdcall CloseThreadpoolWork(HANDLE);
__declspec(dllimport) HANDLE __stdcall CreateThreadpoolWait(WaitCallback, void*, void*);
__declspec(dllimport) void __stdcall SetThreadpoolWait(HANDLE, HANDLE, void*);
__declspec(dllimport) void __stdcall WaitForThreadpoolWaitCallbacks(HANDLE, BOOL);
__declspec(dllimport) void __stdcall CloseThreadpoolWait(HANDLE);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);

static HANDLE done, work, wait;
static DWORD main_tid;
static volatile DWORD calls;

static void __stdcall on_work(void* instance, void* context, HANDLE item) {
    if (!instance || item != work || context != done || GetCurrentThreadId() == main_tid) test_fail("work args\n", 10);
    ++calls;
    SetEvent(done);
}

static DWORD expected = WAIT_OBJECT_0;
static void __stdcall on_wait(void* instance, void* context, HANDLE item, DWORD result) {
    if (!instance || item != wait || context != done || result != expected || GetCurrentThreadId() == main_tid)
        test_fail("wait args\n", 11);
    ++calls;
    SetEvent(done);
}

void mainCRTStartup(void) {
    main_tid = GetCurrentThreadId();
    done = CreateEventA(0, 0, 0, 0);
    HANDLE event = CreateEventA(0, 0, 0, 0);
    wait = CreateThreadpoolWait(on_wait, done, 0);
    if (!event || !done || !wait) test_fail("wait create\n", 1);
    SetThreadpoolWait(wait, event, 0);
    SetThreadpoolWait(wait, 0, 0);
    WaitForThreadpoolWaitCallbacks(wait, 1);
    for (DWORD i = 0; i < 2; ++i) {
        SetThreadpoolWait(wait, event, 0);
        if (!SetEvent(event) || WaitForSingleObject(done, 2000)) test_fail("wait timeout\n", 2);
        WaitForThreadpoolWaitCallbacks(wait, 0);
        if (calls != i + 1) test_fail("wait count\n", 3);
    }
    expected = WAIT_TIMEOUT;
    long long due = -200000;
    SetThreadpoolWait(wait, event, &due);
    if (WaitForSingleObject(done, 2000)) test_fail("wait timer\n", 7);
    WaitForThreadpoolWaitCallbacks(wait, 0);
    if (calls != 3) test_fail("timeout count\n", 8);
    CloseThreadpoolWait(wait);
    CloseHandle(event);
    work = CreateThreadpoolWork(on_work, done, 0);
    if (!work) test_fail("work create\n", 4);
    for (DWORD i = 0; i < 2; ++i) {
        SubmitThreadpoolWork(work);
        if (WaitForSingleObject(done, 2000)) test_fail("work timeout\n", 5);
        WaitForThreadpoolWorkCallbacks(work, 0);
        if (calls != i + 4) test_fail("work count\n", 6);
    }
    CloseThreadpoolWork(work);
    CloseHandle(done);
    test_out("threadpool ok\n");
    ExitProcess(0);
}
