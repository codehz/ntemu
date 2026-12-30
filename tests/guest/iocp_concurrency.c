#include "win.h"

__declspec(dllimport) HANDLE __stdcall CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL __stdcall PostQueuedCompletionStatus(HANDLE, DWORD, ULONG_PTR, void*);
__declspec(dllimport) BOOL __stdcall GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
__declspec(dllimport) DWORD __stdcall GetLastError(void);

enum Action { BLOCK, SWITCH_PORT, RETURN_THREAD };

typedef struct {
    enum Action action;
    HANDLE port, other, resume;
    int active, release, switched, finish;
} Trial;

// Only the controller waits on thread handles. Its bounded joins also guard
// the pure user-mode spins: no Sleep, clock calls or NT waits in those loops.
static void spin(int* flag) {
    while (!__atomic_load_n(flag, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
}

static void publish(int* flag) {
    __atomic_store_n(flag, 1, __ATOMIC_RELEASE);
}

static void post(HANDLE port, DWORD id) {
    if (!PostQueuedCompletionStatus(port, id, 100 + id, port)) test_fail("post failed\n", 2);
}

static void take(HANDLE port, DWORD id, DWORD timeout) {
    DWORD bytes;
    ULONG_PTR key;
    void* context;
    if (!GetQueuedCompletionStatus(port, &bytes, &key, &context, timeout) ||
        bytes != id || key != 100 + id || context != port)
        test_fail("missing or incorrect completion\n", 10 + id);
}

static DWORD __stdcall owner(void* arg) {
    Trial* t = arg;
    take(t->port, 1, 0);
    publish(&t->active);
    spin(&t->release);
    if (t->action == BLOCK) {
        // Only the controller can signal this, and only after the peer exits.
        if (WaitForSingleObject(t->resume, 10000) != WAIT_OBJECT_0)
            test_fail("owner wait failed\n", 3);
    } else if (t->action == SWITCH_PORT) {
        take(t->other, 3, 0);
        publish(&t->switched);
        spin(&t->finish);
    }
    return 0;
}

static void expect_timeout(HANDLE port, DWORD timeout) {
    DWORD bytes;
    ULONG_PTR key;
    void* context = &bytes;
    if (GetQueuedCompletionStatus(port, &bytes, &key, &context, timeout) ||
        GetLastError() != WAIT_TIMEOUT || context)
        test_fail("expected throttled GQCS timeout\n", 4);
}

static DWORD __stdcall peer(void* arg) {
    Trial* t = arg;
    spin(&t->active);
    post(t->port, 2);
    // A completed timed call, not a sleep or a pre-call ready flag, proves
    // contention. The owner cannot leave its spin until both probes return.
    expect_timeout(t->port, 0);
    expect_timeout(t->port, 100);
    publish(&t->release);
    take(t->port, 2, 5000);
    if (t->action == SWITCH_PORT) {
        spin(&t->switched);
        post(t->other, 4);
        expect_timeout(t->other, 100);
    }
    return 0;
}

static void run(enum Action action) {
    Trial t;
    t.action = action;
    t.active = t.release = t.switched = t.finish = 0;
    t.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    t.other = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    t.resume = CreateEventA(0, 0, 0, 0);
    if (!t.port || !t.other || !t.resume) test_fail("setup failed\n", 5);
    post(t.port, 1);
    if (action == SWITCH_PORT) post(t.other, 3);
    HANDLE first = CreateThread(0, 0, owner, &t, 0, 0);
    HANDLE second = CreateThread(0, 0, peer, &t, 0, 0);
    if (!first || !second) test_fail("thread creation failed\n", 6);
    if (WaitForSingleObject(second, 8000) != WAIT_OBJECT_0) test_fail("peer watchdog\n", 7);
    if (action == BLOCK && !SetEvent(t.resume)) test_fail("resume failed\n", 8);
    publish(&t.finish);
    if (WaitForSingleObject(first, 5000) != WAIT_OBJECT_0) test_fail("owner watchdog\n", 9);
    if (action == SWITCH_PORT) take(t.other, 4, 1000);
    CloseHandle(second);
    CloseHandle(first);
    CloseHandle(t.resume);
    CloseHandle(t.other);
    CloseHandle(t.port);
}

void mainCRTStartup(void) {
    run(BLOCK);
    run(SWITCH_PORT);
    run(RETURN_THREAD);
    test_out("iocp concurrency ok\n");
    ExitProcess(0);
}
