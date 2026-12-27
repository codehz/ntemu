// Thread creation, suspended startup, and runtime suspend/resume gates.
#include "win.h"

__declspec(dllimport) BOOL __stdcall TerminateThread(HANDLE, DWORD);
__declspec(dllimport) BOOL __stdcall GetExitCodeThread(HANDLE, DWORD*);

static HANDLE ready, gate, mutex, reader;

static DWORD __stdcall victim(void* arg) {
    if (WaitForSingleObject(mutex, 2000) != WAIT_OBJECT_0) return 9;
    SetEvent(ready);
    if ((ULONG_PTR)arg == 1) WaitForSingleObject(gate, INFINITE);
    else if ((ULONG_PTR)arg == 2) Sleep(INFINITE);
    else if ((ULONG_PTR)arg == 3) {
        BYTE byte;
        DWORD count;
        ReadFile(reader, &byte, 1, &count, 0);
    }
    else for (;;) {}
    return 10;
}

static void terminate_and_wait(HANDLE thread, DWORD status) {
    DWORD code = 0;
    if (!TerminateThread(thread, status) || WaitForSingleObject(thread, 2000) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(thread, &code) || code != status) test_fail("thread: forced exit failed\n", 7);
    CloseHandle(thread);
}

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
    terminate_and_wait(t2, 41);
    ready = CreateEventA(0, 0, 0, 0);
    gate = CreateEventA(0, 1, 0, 0);
    mutex = CreateMutexA(0, 0, 0);
    HANDLE writer;
    if (!CreatePipe(&reader, &writer, 0, 0)) test_fail("thread: pipe setup\n", 11);
    for (DWORD i = 0; i < 24; ++i) {
        HANDLE thread = CreateThread(0, 0, victim, (void*)(ULONG_PTR)(i % 4), 0, &tid);
        if (!thread || WaitForSingleObject(ready, 2000)) test_fail("thread: victim not ready\n", 8);
        if ((i / 4) % 2) Sleep(1);
        terminate_and_wait(thread, 42 + i);
        if (WaitForSingleObject(mutex, 1000) != WAIT_ABANDONED || !ReleaseMutex(mutex))
            test_fail("thread: forced exit did not abandon mutex\n", 9);
    }
    HANDLE parked = CreateThread(0, 0, victim, 0, CREATE_SUSPENDED, &tid);
    terminate_and_wait(parked, 77);
    if (WaitForSingleObject(ready, 0) != WAIT_TIMEOUT) test_fail("thread: parked victim ran\n", 10);
    CloseHandle(reader);
    CloseHandle(writer);
    CloseHandle(mutex);
    CloseHandle(gate);
    CloseHandle(ready);
    test_out("thread ok\n");
    ExitProcess(0);
}
