#include "worker_factory.h"

static HANDLE gate, started, finished;
static DWORD serial;
static DWORD worker(void* arg) {
    DWORD id = __atomic_fetch_add(&serial, 1, __ATOMIC_SEQ_CST);
    if (ready(factory)) test_fail("registration\n", 12);
    if (!id) {
        configure(9, 1);
        if (WaitForSingleObject(started, 2000)) test_fail("long callback compensation\n", 13);
        configure(9, 2);
        configure(9, 0);
        configure(9, 3);
        SetEvent(finished);
        return 0;
    }
    SetEvent(started);
    if (WaitForSingleObject(gate, 3000)) test_fail("gate\n", 14);
    // Releases are queued behind existing I/O, and reinserted behind any
    // intervening I/O. An ordinary zero-key packet must not consume one.
    ULONG_PTR keys[] = {4, 0, 0, 8, 0};
    for (DWORD i = 0; i < 5; ++i) {
        Packet p;
        DWORD n;
        if (take(factory, &p, 1, &n, 0) || n != 1 || p.key != keys[i] || p.bytes != (i == 1 ? 123 : 0))
            test_fail("completion order\n", 15);
    }
    SetEvent(finished);
    return 0;
}

void mainCRTStartup(void) {
    started = CreateEventA(0, 0, 0, 0);
    finished = CreateEventA(0, 0, 0, 0);
    gate = CreateEventA(0, 1, 0, 0);
    start_factory(worker, 2);
    configure(8, 1);
    configure(4, 1);
    if (WaitForSingleObject(finished, 2500) || snapshot().total != 1) test_fail("retirement\n", 16);
    configure(5, 1);
    if (!PostQueuedCompletionStatus(port, 0, 4, 0) || !PostQueuedCompletionStatus(port, 123, 0, 0) ||
        release_worker(factory) || release_worker(factory) || !PostQueuedCompletionStatus(port, 0, 8, 0))
        test_fail("queue\n", 17);
    DWORD depth;
    if (NtQueryIoCompletion(port, 0, &depth, 4, 0) || depth != 4 || snapshot().releases != 2)
        test_fail("coalescing\n", 18);
    SetEvent(gate);
    if (WaitForSingleObject(finished, 2000) || snapshot().releases) test_fail("release backlog\n", 19);
    test_out("factory order ok\n");
    ExitProcess(0);
}
