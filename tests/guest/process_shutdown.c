// NULL terminates peer threads while preserving the caller for DLL detach.
#include "win.h"

__declspec(dllimport) DWORD NtTerminateProcess(HANDLE, DWORD);
__declspec(dllimport) BOOL GetExitCodeThread(HANDLE, DWORD*);
static HANDLE ready;

static DWORD worker(void* arg) {
    SetEvent(ready);
    if (arg) for (;;) {}
    Sleep(INFINITE);
    return 1;
}

void mainCRTStartup(void) {
    ready = CreateEventA(0, 0, 0, 0);
    HANDLE threads[2];
    for (DWORD i = 0; i < 2; ++i) {
        threads[i] = CreateThread(0, 0, worker, (void*)(ULONG_PTR)i, 0, 0);
        if (!threads[i] || WaitForSingleObject(ready, 2000) != WAIT_OBJECT_0) test_fail("start peer", 1);
    }
    if (NtTerminateProcess(0, 37)) test_fail("terminate peers", 2);
    for (DWORD i = 0; i < 2; ++i) {
        DWORD status;
        if (WaitForSingleObject(threads[i], 2000) != WAIT_OBJECT_0 ||
            !GetExitCodeThread(threads[i], &status) || status != 37) test_fail("peer exit", 3);
        CloseHandle(threads[i]);
    }
    CloseHandle(ready);
    test_out("process shutdown ok\n");
    ExitProcess(0);
}
