// A completion must wake another worker without a minimum or CallbackMayRunLong.
#include "win.h"

typedef void (__stdcall *WorkCallback)(void*, void*, HANDLE);
typedef void (__stdcall *WaitCallback)(void*, void*, HANDLE, DWORD);
typedef void (__stdcall *IoCallback)(void*, void*, void*, DWORD, ULONG_PTR, HANDLE);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall CreateThreadpool(void*);
__declspec(dllimport) void __stdcall SetThreadpoolThreadMaximum(HANDLE, DWORD);
__declspec(dllimport) BOOL __stdcall SetThreadpoolThreadMinimum(HANDLE, DWORD);
__declspec(dllimport) void __stdcall CloseThreadpool(HANDLE);
__declspec(dllimport) HANDLE __stdcall CreateThreadpoolWork(WorkCallback, void*, void*);
__declspec(dllimport) void __stdcall SubmitThreadpoolWork(HANDLE);
__declspec(dllimport) void __stdcall WaitForThreadpoolWorkCallbacks(HANDLE, BOOL);
__declspec(dllimport) void __stdcall CloseThreadpoolWork(HANDLE);
__declspec(dllimport) HANDLE __stdcall CreateThreadpoolWait(WaitCallback, void*, void*);
__declspec(dllimport) void __stdcall SetThreadpoolWait(HANDLE, HANDLE, void*);
__declspec(dllimport) void __stdcall WaitForThreadpoolWaitCallbacks(HANDLE, BOOL);
__declspec(dllimport) void __stdcall CloseThreadpoolWait(HANDLE);
__declspec(dllimport) HANDLE __stdcall CreateThreadpoolIo(HANDLE, IoCallback, void*, void*);
__declspec(dllimport) void __stdcall StartThreadpoolIo(HANDLE);
__declspec(dllimport) void __stdcall WaitForThreadpoolIoCallbacks(HANDLE, BOOL);
__declspec(dllimport) void __stdcall CloseThreadpoolIo(HANDLE);

static HANDLE ready, gate, done, work, dependent;
static DWORD owner, blocker;
static volatile DWORD calls;
static ULONG_PTR ov[4];
static char buffer, expected;

static void __stdcall block(void* instance, void* context, HANDLE item) {
    blocker = GetCurrentThreadId();
    if (!instance || context != ready || item != work || blocker == owner) test_fail("block args\n", 1);
    if (!SetEvent(ready) || WaitForSingleObject(gate, 10000) != WAIT_OBJECT_0) test_fail("block gate\n", 2);
}

static void complete(void* instance, void* context, HANDLE item) {
    DWORD tid = GetCurrentThreadId();
    if (!instance || context != done || item != dependent || tid == owner || tid == blocker)
        test_fail("dependent args\n", 3);
    if (WaitForSingleObject(gate, 0) != WAIT_TIMEOUT) test_fail("gate already open\n", 4);
    ++calls;
    if (!SetEvent(done)) test_fail("dependent signal\n", 5);
}

static void __stdcall on_wait(void* instance, void* context, HANDLE item, DWORD result) {
    if (result != WAIT_OBJECT_0) test_fail("wait result\n", 6);
    complete(instance, context, item);
}

static void __stdcall on_io(void* instance, void* context, void* request, DWORD error, ULONG_PTR bytes, HANDLE item) {
    if (request != ov || error || bytes != 1 || ov[0] || ov[1] != 1 || buffer != expected)
        test_fail("pipe read result\n", 7);
    complete(instance, context, item);
}

// Use a fresh pool per source so the first I/O cannot inherit a spare wait worker.
static void exercise(HANDLE reader, HANDLE writer) {
    struct { DWORD version; HANDLE pool, unused[5]; DWORD flags, priority, size; } env;
    test_zero(&env, sizeof(env));
    env.version = 3;
    env.priority = 1;
    env.size = sizeof(env);
    env.pool = CreateThreadpool(0);
    if (!env.pool) test_fail("pool create\n", 8);
    SetThreadpoolThreadMaximum(env.pool, 2);
    if (!SetThreadpoolThreadMinimum(env.pool, 0)) test_fail("pool minimum\n", 9);
    work = CreateThreadpoolWork(block, ready, &env);
    HANDLE trigger = 0;
    if (reader) {
        dependent = CreateThreadpoolIo(reader, on_io, done, &env);
    } else {
        trigger = CreateEventA(0, 0, 0, 0);
        if (!trigger) test_fail("trigger create\n", 10);
        dependent = CreateThreadpoolWait(on_wait, done, &env);
    }
    if (!work || !dependent) test_fail("callback create\n", 11);

    calls = 0;
    for (DWORD round = 0; round < 8; ++round) {
        SubmitThreadpoolWork(work);
        if (WaitForSingleObject(ready, 3000) != WAIT_OBJECT_0) test_fail("block start\n", 12);
        if (reader) {
            DWORD n;
            expected = (char)('a' + round);
            test_zero(ov, sizeof(ov));
            StartThreadpoolIo(dependent);
            if (ReadFile(reader, &buffer, 1, &n, ov) || GetLastError() != 997 || calls != round)
                test_fail("pipe read not pending\n", 13);
            if (!WriteFile(writer, &expected, 1, &n, 0) || n != 1) test_fail("pipe write\n", 14);
            if (WaitForSingleObject(done, 3000) != WAIT_OBJECT_0) test_fail("blocked I/O timeout\n", 15);
            WaitForThreadpoolIoCallbacks(dependent, 0);
        } else {
            SetThreadpoolWait(dependent, trigger, 0);
            if (calls != round || !SetEvent(trigger)) test_fail("wait trigger\n", 16);
            if (WaitForSingleObject(done, 3000) != WAIT_OBJECT_0) test_fail("blocked wait timeout\n", 17);
            WaitForThreadpoolWaitCallbacks(dependent, 0);
        }
        if (calls != round + 1) test_fail("dependent count\n", 18);
        if (!SetEvent(gate)) test_fail("gate release\n", 19);
        WaitForThreadpoolWorkCallbacks(work, 0);
    }
    if (reader) CloseThreadpoolIo(dependent);
    else {
        CloseThreadpoolWait(dependent);
        CloseHandle(trigger);
    }
    CloseThreadpoolWork(work);
    CloseThreadpool(env.pool);
}

void mainCRTStartup(void) {
    owner = GetCurrentThreadId();
    ready = CreateEventA(0, 0, 0, 0);
    gate = CreateEventA(0, 0, 0, 0);
    done = CreateEventA(0, 0, 0, 0);
    if (!ready || !gate || !done) test_fail("events create\n", 20);
    exercise(0, 0);

    static char name[] = "\\\\.\\pipe\\nt-blocked-00000000";
    for (int i = 0; i < 8; ++i) name[sizeof(name)-2-i] = "0123456789abcdef"[(owner >> (4*i)) & 15];
    HANDLE reader = CreateNamedPipeA(name, 0x40000003, 0, 1, 4096, 4096, 0, 0);
    HANDLE writer = CreateFileA(name, 0xc0000000, 0, 0, 3, 0, 0);
    if (reader == INVALID_HANDLE_VALUE || writer == INVALID_HANDLE_VALUE) test_fail("pipe create\n", 21);
    exercise(reader, writer);
    CloseHandle(writer);
    CloseHandle(reader);
    CloseHandle(done);
    CloseHandle(gate);
    CloseHandle(ready);
    test_out("threadpool blocked ok\n");
    ExitProcess(0);
}
