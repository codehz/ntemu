// Synchronization object boundary behavior: mutex recursion/abandonment, named event
// state sharing, WaitAll atomicity, PulseEvent, and semaphore count limits.
#include "win.h"

static HANDLE g_ready;
static HANDLE g_mutex;

static DWORD __stdcall abandon_worker(void* param) {
    (void)param;
    WaitForSingleObject(g_mutex, INFINITE);
    SetEvent(g_ready);
    return 0;
}

void mainCRTStartup(void) {
    HANDLE mu = CreateMutexA(0, 1, 0);
    if (mu == INVALID_HANDLE_VALUE || !mu) test_fail("sync edge: create mutex failed\n", 1);
    if (WaitForSingleObject(mu, 0) != WAIT_OBJECT_0)
        test_fail("sync edge: recursive wait failed\n", 2);
    if (!ReleaseMutex(mu) || !ReleaseMutex(mu))
        test_fail("sync edge: recursive release failed\n", 3);
    if (WaitForSingleObject(mu, 0) != WAIT_OBJECT_0)
        test_fail("sync edge: reacquire failed\n", 4);
    if (!ReleaseMutex(mu)) test_fail("sync edge: final release failed\n", 5);
    CloseHandle(mu);

    g_ready = CreateEventA(0, 1, 0, 0);
    g_mutex = CreateMutexA(0, 0, 0);
    if (g_ready == INVALID_HANDLE_VALUE || !g_ready || g_mutex == INVALID_HANDLE_VALUE || !g_mutex)
        test_fail("sync edge: create abandon objects failed\n", 6);
    HANDLE th = CreateThread(0, 0, abandon_worker, 0, 0, 0);
    if (th == INVALID_HANDLE_VALUE || !th) test_fail("sync edge: create worker failed\n", 7);
    if (WaitForSingleObject(g_ready, 2000) != WAIT_OBJECT_0)
        test_fail("sync edge: worker acquire failed\n", 8);
    if (WaitForSingleObject(th, 2000) != WAIT_OBJECT_0)
        test_fail("sync edge: worker exit failed\n", 9);
    if (WaitForSingleObject(g_mutex, 0) != WAIT_ABANDONED)
        test_fail("sync edge: abandoned wait failed\n", 10);
    if (!ReleaseMutex(g_mutex)) test_fail("sync edge: abandoned release failed\n", 11);
    CloseHandle(th);
    CloseHandle(g_mutex);
    CloseHandle(g_ready);

    HANDLE ev1 = CreateEventA(0, 1, 0, "NtSyncEdgeEvent");
    if (ev1 == INVALID_HANDLE_VALUE || !ev1) test_fail("sync edge: named event failed\n", 12);
    HANDLE ev2 = OpenEventA(EVENT_ALL_ACCESS, 0, "NtSyncEdgeEvent");
    if (ev2 == INVALID_HANDLE_VALUE || !ev2) test_fail("sync edge: open event failed\n", 13);
    if (!SetEvent(ev1)) test_fail("sync edge: set named event failed\n", 14);
    if (WaitForSingleObject(ev2, 0) != WAIT_OBJECT_0)
        test_fail("sync edge: shared wait failed\n", 15);
    if (!ResetEvent(ev2)) test_fail("sync edge: reset named event failed\n", 16);
    if (WaitForSingleObject(ev1, 0) != WAIT_TIMEOUT)
        test_fail("sync edge: shared reset failed\n", 17);
    CloseHandle(ev2);
    CloseHandle(ev1);

    HANDLE a = CreateEventA(0, 1, 0, 0);
    HANDLE b = CreateEventA(0, 1, 0, 0);
    if (a == INVALID_HANDLE_VALUE || !a || b == INVALID_HANDLE_VALUE || !b)
        test_fail("sync edge: create waitall events failed\n", 18);
    HANDLE hs[2] = {a, b};
    if (!SetEvent(a)) test_fail("sync edge: set first event failed\n", 19);
    if (WaitForMultipleObjects(2, hs, 1, 10) != WAIT_TIMEOUT)
        test_fail("sync edge: partial waitall failed\n", 20);
    if (!SetEvent(b)) test_fail("sync edge: set second event failed\n", 21);
    if (WaitForMultipleObjects(2, hs, 1, 0) != WAIT_OBJECT_0)
        test_fail("sync edge: complete waitall failed\n", 22);
    if (!PulseEvent(a)) test_fail("sync edge: pulse failed\n", 23);
    if (WaitForSingleObject(a, 0) != WAIT_TIMEOUT)
        test_fail("sync edge: pulse clear failed\n", 24);
    CloseHandle(a);
    CloseHandle(b);

    HANDLE sem = CreateSemaphoreA(0, 1, 2, 0);
    if (sem == INVALID_HANDLE_VALUE || !sem) test_fail("sync edge: create semaphore failed\n", 25);
    if (WaitForSingleObject(sem, 0) != WAIT_OBJECT_0)
        test_fail("sync edge: semaphore consume failed\n", 26);
    if (WaitForSingleObject(sem, 0) != WAIT_TIMEOUT)
        test_fail("sync edge: empty semaphore failed\n", 27);
    long prev = -1;
    if (!ReleaseSemaphore(sem, 1, &prev) || prev != 0)
        test_fail("sync edge: semaphore first release failed\n", 28);
    if (!ReleaseSemaphore(sem, 1, &prev) || prev != 1)
        test_fail("sync edge: semaphore second release failed\n", 29);
    if (ReleaseSemaphore(sem, 1, 0))
        test_fail("sync edge: semaphore overflow succeeded\n", 30);
    CloseHandle(sem);

    test_out("sync edge ok\n");
    ExitProcess(0);
}
