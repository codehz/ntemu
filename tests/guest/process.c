// Child creation, readiness notification, and remote termination.
#include "win.h"

void mainCRTStartup(void) {
    char path[600];
    char cmd[600];
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;

    test_sibling(path, sizeof(path), "child.exe");
    test_copy(cmd, path);
    test_zero(&si, sizeof(si));
    test_zero(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi))
        test_fail("process: create child failed\n", 1);
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 || code != 0) test_fail("process: child wait failed\n", 2);

    test_sibling(path, sizeof(path), "sleep.exe");
    test_copy(cmd, path);
    test_zero(&si, sizeof(si));
    test_zero(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi))
        test_fail("process: create sleeper failed\n", 3);
    if (!TerminateProcess(pi.hProcess, 99)) test_fail("process: terminate failed\n", 4);
    wr = WaitForSingleObject(pi.hProcess, 3000);
    code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 || code != 99) test_fail("process: terminate wait failed\n", 5);

    test_out("process ok\n");
    ExitProcess(0);
}
