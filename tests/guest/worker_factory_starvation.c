#include "worker_factory.h"

static HANDLE entered, gate, served;
static DWORD worker(void* arg) {
    Packet packet;
    DWORD count;
    if (arg != &port || ready(factory) || take(factory, &packet, 1, &count, 0) || count != 1)
        test_fail("worker wait\n", 4);
    if (packet.key == 10) {
        SetEvent(entered);
        if (WaitForSingleObject(gate, 4000)) test_fail("gate timeout\n", 5);
    } else if (packet.key == 20) {
        SetEvent(served);
    } else test_fail("unexpected key\n", 6);
    return 0;
}

void mainCRTStartup(void) {
    entered = CreateEventA(0, 1, 0, 0);
    gate = CreateEventA(0, 1, 0, 0);
    served = CreateEventA(0, 1, 0, 0);
    start_factory(worker, 2);
    configure(3, 1);
    if (snapshot().bindings != 1 || !PostQueuedCompletionStatus(port, 0, 10, 0) || WaitForSingleObject(entered, 2000))
        test_fail("first worker\n", 7);
    // No minimum or explicit release. Only an IOCP notification can start B.
    if (!PostQueuedCompletionStatus(port, 0, 20, 0)) test_fail("post B\n", 8);
    if (WaitForSingleObject(served, 1000)) {
        DWORD depth;
        FactoryInfo info = snapshot();
        if (NtQueryIoCompletion(port, 0, &depth, sizeof(depth), 0) || depth != 1 || info.total != 1 ||
            info.pending || info.waiting) test_fail("unexpected queue state\n", 10);
        test_fail("completion stranded\n", 9);
    }
    SetEvent(gate);
    test_out("factory dispatch ok\n");
    ExitProcess(0);
}
