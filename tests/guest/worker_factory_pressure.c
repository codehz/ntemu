#include "worker_factory.h"

static HANDLE blocked, gate, complete;
static DWORD arrived, consumed;
static DWORD worker(void* arg) {
    if (ready(factory)) test_fail("ready\n", 4);
    for (;;) {
        Packet packet;
        DWORD n;
        DWORD s = take(factory, &packet, 1, &n, 0);
        if (s == 0x102 || s == 0x80) return 0;
        if (s || n != 1 || packet.key != 21) test_fail("bad packet\n", 5);
        if (__atomic_add_fetch(&arrived, 1, __ATOMIC_SEQ_CST) == 4) SetEvent(blocked);
        if (WaitForSingleObject(gate, 3000)) test_fail("gate\n", 6);
        if (__atomic_add_fetch(&consumed, 1, __ATOMIC_SEQ_CST) == 64) SetEvent(complete);
    }
}

static void await_idle(DWORD target) {
    for (int i = 0; i < 500; ++i) {
        FactoryInfo info = snapshot();
        if (info.total == target && info.waiting == target && !info.pending) return;
        Sleep(2);
    }
    test_fail("idle target\n", 7);
}

void mainCRTStartup(void) {
    blocked = CreateEventA(0, 1, 0, 0);
    gate = CreateEventA(0, 1, 0, 0);
    complete = CreateEventA(0, 1, 0, 0);
    start_factory(worker, 4);
    configure(3, 1);
    configure(4, 1);
    configure(14, 1);
    for (DWORD i = 0; i < 64; ++i)
        if (!PostQueuedCompletionStatus(port, 0, 21, 0)) test_fail("burst\n", 8);
    if (WaitForSingleObject(blocked, 2000) || snapshot().total != 4 || snapshot().pending)
        test_fail("soft/hard limits\n", 9);
    SetEvent(gate);
    if (WaitForSingleObject(complete, 2000)) test_fail("drain\n", 10);
    await_idle(4);
    configure(5, 2);
    await_idle(2);
    long long idle = -300000;
    if (set_factory(factory, 2, &idle, sizeof(idle))) test_fail("set idle\n", 11);
    await_idle(1);
    Sleep(80);
    if (snapshot().total != 1 || consumed != 64) test_fail("minimum\n", 12);
    configure(4, 0);
    await_idle(0);
    if (!PostQueuedCompletionStatus(port, 0, 21, 0)) test_fail("restart\n", 13);
    for (int i = 0; i < 500 && __atomic_load_n(&consumed, __ATOMIC_SEQ_CST) == 64; ++i) Sleep(2);
    if (consumed != 65) test_fail("lost notification\n", 14);
    await_idle(0);
    CloseHandle(factory);
    CloseHandle(port);
    // Repeatedly close an armed factory while its manager is reconfiguring.
    for (DWORD i = 0; i < 32; ++i) {
        start_factory(worker, 1);
        configure(3, 1);
        configure(3, (DWORD)-1);
        if (snapshot().bindings || !CloseHandle(factory) || !CloseHandle(port)) test_fail("close race\n", 15);
    }
    test_out("factory pressure ok\n");
    ExitProcess(0);
}
