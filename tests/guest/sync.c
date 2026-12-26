// Event/semaphore waits, timeouts, and cross-thread wakeups.
#include "win.h"

struct WakeArgs {
    HANDLE event;
    HANDLE semaphore;
};

static DWORD __stdcall setter(void* param) {
    struct WakeArgs* args = (struct WakeArgs*)param;
    Sleep(80);
    SetEvent(args->event);
    ReleaseSemaphore(args->semaphore, 1, 0);
    return 0;
}

void mainCRTStartup(void) {
    HANDLE ev = CreateEventA(0, 1, 0, 0);
    if (ev == INVALID_HANDLE_VALUE) test_fail("sync: create event failed\n", 1);
    DWORD r = WaitForSingleObject(ev, 20);
    if (r != WAIT_TIMEOUT) test_fail("sync: timeout failed\n", 2);
    SetEvent(ev);
    r = WaitForSingleObject(ev, 0);
    if (r != WAIT_OBJECT_0) test_fail("sync: signaled wait failed\n", 3);

    HANDLE ev2 = CreateEventA(0, 0, 0, 0);
    HANDLE sem = CreateSemaphoreA(0, 0, 4, 0);
    if (ev2 == INVALID_HANDLE_VALUE || sem == INVALID_HANDLE_VALUE)
        test_fail("sync: create objects failed\n", 4);
    struct WakeArgs args;
    args.event = ev2;
    args.semaphore = sem;
    DWORD tid = 0;
    HANDLE th = CreateThread(0, 0, setter, &args, 0, &tid);
    if (th == INVALID_HANDLE_VALUE) test_fail("sync: create worker failed\n", 5);
    r = WaitForSingleObject(ev2, 2000);
    if (r != WAIT_OBJECT_0) test_fail("sync: wake failed\n", 6);
    HANDLE handles[2] = {ev2, sem};
    r = WaitForMultipleObjects(2, handles, 0, 2000);
    if (r != 1) test_fail("sync: semaphore wait failed\n", 7);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(sem);
    CloseHandle(ev2);
    CloseHandle(ev);
    test_out("sync ok\n");
    ExitProcess(0);
}
