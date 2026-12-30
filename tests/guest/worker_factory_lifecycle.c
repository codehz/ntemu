#include "worker_factory.h"

static HANDLE entered, gate, done;
static DWORD mode;
static DWORD worker(void* arg) {
    if (mode == 1) {
        SetEvent(entered);
        if (WaitForSingleObject(gate, 2000) || ready(factory) != 0xc000010a) test_fail("late ready\n", 4);
    } else {
        if (ready(factory) || !ready(factory)) test_fail("duplicate ready\n", 5);
        if (mode == 2) {
            configure(4, 0);
            SetEvent(entered);
            return 0;
        }
        Packet p;
        DWORD n;
        if (take(factory, &p, 1, &n, 0) != 0x80) test_fail("shutdown wait\n", 6);
    }
    SetEvent(done);
    return 0;
}

void mainCRTStartup(void) {
    entered = CreateEventA(0, 0, 0, 0);
    done = CreateEventA(0, 0, 0, 0);
    gate = CreateEventA(0, 1, 0, 0);
    for (mode = 0; mode < 3; ++mode) {
        start_factory(worker, 1);
        configure(4, 1);
        if (!mode) {
            for (int i = 0; i < 200 && !snapshot().waiting; ++i) Sleep(2);
            if (!snapshot().waiting || !CloseHandle(factory) || WaitForSingleObject(done, 2000))
                test_fail("last close\n", 7);
        } else {
            if (WaitForSingleObject(entered, 2000)) test_fail("start\n", 8);
            if (mode == 1) {
                DWORD refs = 12;
                if (snapshot().pending != 1 || snapshot().total || shutdown_factory(factory, &refs) || refs != 13 ||
                    shutdown_factory(factory, &refs) || refs != 13 || snapshot().pending) test_fail("transfer\n", 9);
                SetEvent(gate);
                if (WaitForSingleObject(done, 2000)) test_fail("late exit\n", 10);
            } else {
                for (int i = 0; i < 200 && snapshot().total; ++i) Sleep(2);
                if (snapshot().total || snapshot().pending) test_fail("exit accounting\n", 11);
            }
            CloseHandle(factory);
        }
        CloseHandle(port);
    }
    test_out("factory lifetime ok\n");
    ExitProcess(0);
}
