// Thread creation, suspended startup, and runtime suspend/resume gates.
#include "win.h"

static volatile DWORD counter = 0;

static DWORD __stdcall short_worker(void* param) {
    (void)param;
    for (int i = 0; i < 50; ++i) {
        counter++;
        Sleep(1);
    }
    return 7;
}

static DWORD __stdcall spin_worker(void* param) {
    (void)param;
    for (;;) {
        counter++;
        Sleep(1);
    }
}

void mainCRTStartup(void) {
    DWORD tid = 0;
    counter = 0;
    HANDLE t1 = CreateThread(0, 0, short_worker, 0, CREATE_SUSPENDED, &tid);
    if (t1 == INVALID_HANDLE_VALUE) test_fail("thread: create failed\n", 1);
    Sleep(50);
    if (counter != 0) test_fail("thread: suspended thread ran\n", 2);
    ResumeThread(t1);
    WaitForSingleObject(t1, 5000);
    if (counter == 0) test_fail("thread: resume failed\n", 3);
    CloseHandle(t1);

    counter = 0;
    HANDLE t2 = CreateThread(0, 0, spin_worker, 0, 0, &tid);
    if (t2 == INVALID_HANDLE_VALUE) test_fail("thread: create spinner failed\n", 4);
    Sleep(100);
    SuspendThread(t2);
    Sleep(20);
    DWORD before = counter;
    Sleep(100);
    DWORD after = counter;
    if (before != after) test_fail("thread: suspend failed\n", 5);
    ResumeThread(t2);
    Sleep(100);
    if (counter <= after) test_fail("thread: resume spinner failed\n", 6);
    CloseHandle(t2);
    test_out("thread ok\n");
    ExitProcess(0);
}
