#include "win.h"

__declspec(dllimport) HANDLE __stdcall CreateWaitableTimerA(void*, BOOL, LPCSTR);
__declspec(dllimport) BOOL __stdcall SetWaitableTimer(HANDLE, long long*, long, void*, void*, BOOL);
__declspec(dllimport) HANDLE __stdcall CreateFileMappingA(HANDLE, void*, DWORD, DWORD, DWORD, LPCSTR);
__declspec(dllimport) void* __stdcall MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, ULONG_PTR);
__declspec(dllimport) BOOL __stdcall UnmapViewOfFile(void*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);

enum { EVENT, MUTEX, TIMER, FILE_HANDLE, SECTION, COUNT };

static void child(HANDLE pipe) {
    HANDLE h[COUNT];
    DWORD n;
    if (!ReadFile(pipe, h, sizeof(h), &n, 0) || n != sizeof(h)) test_fail("transfer: read\n", 1);
    CloseHandle(pipe);
    if (!SetEvent(h[EVENT]) || WaitForSingleObject(h[MUTEX], 0) != WAIT_TIMEOUT)
        test_fail("transfer: sync\n", 2);
    long long due = -10000;
    if (!SetWaitableTimer(h[TIMER], &due, 0, 0, 0, 0)) test_fail("transfer: timer\n", 3);
    char c;
    if (!ReadFile(h[FILE_HANDLE], &c, 1, &n, 0) || n != 1 || c != 'b') test_fail("transfer: offset\n", 4);
    DWORD* view = MapViewOfFile(h[SECTION], 2, 0, 0, 4096);
    if (!view || *view != 42) test_fail("transfer: map\n", 5);
    for (int i = 0; i < COUNT; ++i)
        if (!CloseHandle(h[i])) test_fail("transfer: close\n", 6);
    *view = 99;
    if (!UnmapViewOfFile(view)) test_fail("transfer: unmap\n", 7);
    ExitProcess(0);
}

void mainCRTStartup(void) {
    WORD digits[12];
    if (GetEnvironmentVariableW(L"NTEMU_TRANSFER_PIPE", digits, 12)) {
        ULONG_PTR value = 0;
        for (int i = 0; i < 10; ++i) value = value * 10 + digits[i] - '0';
        child((HANDLE)value);
    }
    HANDLE rd, wr, pipe, self = GetCurrentProcess();
    if (!CreatePipe(&rd, &wr, 0, 0) || !DuplicateHandle(self, rd, self, &pipe, 0, 1, 2))
        test_fail("transfer: pipe\n", 8);
    CloseHandle(rd);
    ULONG_PTR value = (ULONG_PTR)pipe;
    digits[10] = 0;
    for (int i = 9; i >= 0; --i, value /= 10) digits[i] = '0' + value % 10;
    if (!SetEnvironmentVariableW(L"NTEMU_TRANSFER_PIPE", digits)) test_fail("transfer: env\n", 9);
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "transfer.exe");
    test_copy(cmd, path);
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(path, cmd, 0, 0, 1, 0, 0, 0, &si, &pi)) test_fail("transfer: spawn\n", 10);
    CloseHandle(pipe);
    HANDLE h[COUNT], remote[COUNT];
    h[EVENT] = CreateEventA(0, 1, 0, 0);
    h[MUTEX] = CreateMutexA(0, 1, 0);
    h[TIMER] = CreateWaitableTimerA(0, 1, 0);
    test_sibling(path, sizeof(path), "nt-file-transfer.tmp");
    DWORD n;
    HANDLE out = CreateFileA(path, 0x40000000, 7, 0, 2, 0, 0);
    if (!WriteFile(out, "abc", 3, &n, 0) || n != 3 || !CloseHandle(out)) test_fail("transfer: seed\n", 11);
    h[FILE_HANDLE] = CreateFileA(path, 0x80000000, 7, 0, 3, FILE_FLAG_DELETE_ON_CLOSE, 0);
    char c;
    if (!ReadFile(h[FILE_HANDLE], &c, 1, &n, 0) || n != 1 || c != 'a') test_fail("transfer: first\n", 12);
    h[SECTION] = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, 4, 0, 4096, 0);
    DWORD* view = MapViewOfFile(h[SECTION], 2, 0, 0, 4096);
    if (!view) test_fail("transfer: section\n", 13);
    *view = 42;
    // Like a cache publisher, deliver only the granted section rights.
    HANDLE reduced, denied;
    if (!DuplicateHandle(self, h[SECTION], self, &reduced, 4, 0, 8) ||
        DuplicateHandle(self, reduced, pi.hProcess, &denied, 2, 0, 8) || GetLastError() != 5)
        test_fail("transfer: section rights\n", 18);
    CloseHandle(reduced);
    for (int i = 0; i < COUNT; ++i)
        if (!DuplicateHandle(self, h[i], pi.hProcess, &remote[i], i == SECTION ? 6 : 0, 0, i == SECTION ? 8 : 2))
            test_fail("transfer: duplicate\n", 20 + i);
    // The staged reference must keep the backing alive until the child imports it.
    if (!CloseHandle(h[SECTION]) || !WriteFile(wr, remote, sizeof(remote), &n, 0) || n != sizeof(remote))
        test_fail("transfer: send\n", 14);
    CloseHandle(wr);
    DWORD code;
    if (WaitForSingleObject(pi.hProcess, 5000) || !GetExitCodeProcess(pi.hProcess, &code) || code)
        test_fail("transfer: child\n", 15);
    if (*view != 99 || !UnmapViewOfFile(view) || WaitForSingleObject(h[EVENT], 0) ||
        WaitForSingleObject(h[TIMER], 2000) || !ReleaseMutex(h[MUTEX])) test_fail("transfer: state\n", 16);
    if (!ReadFile(h[FILE_HANDLE], &c, 1, &n, 0) || n != 1 || c != 'c') test_fail("transfer: last\n", 17);
    for (int i = 0; i < SECTION; ++i) CloseHandle(h[i]);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    test_out("transfer ok\n");
    ExitProcess(0);
}
