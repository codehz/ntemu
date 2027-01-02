// Child creation, readiness notification, and remote termination.
#include "win.h"

__declspec(dllimport) HANDLE __stdcall OpenProcess(DWORD access, BOOL inherit, DWORD pid);
__declspec(dllimport) DWORD __stdcall GetLastError(void);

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
    if (!SetEnvironmentVariableW(L"NTEMU_CASE", L"p")) test_fail("process: set env failed\n", 6);
    if (!CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi))
        test_fail("process: create child failed\n", 1);
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 || code != 0) test_fail("process: child wait failed\n", 2);
    unsigned short value[8];
    if (GetEnvironmentVariableW(L"NTEMU_CASE", value, 8) != 1 || value[0] != L'p')
        test_fail("process: parent env changed\n", 7);

    // Larger than a server RPC packet, with the sentinel after the padding.
    static unsigned short block[31032];
    block[0] = L'A';
    block[1] = L'=';
    for (unsigned i = 2; i < 31000; ++i) block[i] = L'x';
    const unsigned short tail[] = L"NTEMU_CASE=界";
    for (unsigned i = 0; i < sizeof(tail) / 2; ++i) block[31001 + i] = tail[i];
    for (unsigned i = 0; i < 2; ++i) {
        test_copy(cmd, path);
        if (!CreateProcessA(path, cmd, 0, 0, 0, 0x400, block, 0, &si, &pi))
            test_fail("process: explicit env create failed\n", 8);
        wr = WaitForSingleObject(pi.hProcess, 5000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (wr != WAIT_OBJECT_0 || code != 11 + i) test_fail("process: explicit env mismatch\n", 9);
        block[0] = block[1] = 0;
    }

    test_sibling(path, sizeof(path), "sleep.exe");
    test_copy(cmd, path);
    test_zero(&si, sizeof(si));
    test_zero(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi))
        test_fail("process: create sleeper failed\n", 3);
    HANDLE query = OpenProcess(0x1000, 0, pi.dwProcessId);
    if (!query || TerminateProcess(query, 98) || GetLastError() != 5)
        test_fail("process: query handle granted terminate\n", 13);
    CloseHandle(query);
    if (!TerminateProcess(pi.hProcess, 99)) test_fail("process: terminate failed\n", 4);
    wr = WaitForSingleObject(pi.hProcess, 3000);
    code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    HANDLE retained = OpenProcess(0x1000, 0, pi.dwProcessId);
    if (!retained) test_fail("process: exited process lost while held\n", 10);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 || code != 99) test_fail("process: terminate wait failed\n", 5);
    if (!GetExitCodeProcess(retained, &code) || code != 99) test_fail("process: retained status lost\n", 11);
    CloseHandle(retained);
    if (OpenProcess(0x1000, 0, pi.dwProcessId)) test_fail("process: pid survived final close\n", 12);

    test_out("process ok\n");
    ExitProcess(0);
}
