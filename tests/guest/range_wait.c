#include "win.h"

typedef struct {
    ULONG_PTR status, bytes, offset;
    HANDLE event;
} Request;
__declspec(dllimport) BOOL LockFileEx(HANDLE, DWORD, DWORD, DWORD, DWORD, Request*);
__declspec(dllimport) BOOL UnlockFileEx(HANDLE, DWORD, DWORD, DWORD, Request*);
__declspec(dllimport) BOOL CancelIoEx(HANDLE, Request*);
__declspec(dllimport) DWORD GetLastError(void);

static void queue(HANDLE h, Request* r) {
    if (LockFileEx(h, 2, 0, 8, 0, r) || GetLastError() != 997 || WaitForSingleObject(r->event, 0) != WAIT_TIMEOUT)
        test_fail("missing wait\n", 1);
}

void mainCRTStartup(void) {
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "nt-file-range.tmp");
    WORD env[4];
    Request r;
    test_zero(&r, sizeof(r));
    if (GetEnvironmentVariableW(L"NTEMU_RANGE_CHILD", env, 4)) {
        HANDLE owner = CreateFileA(path, 0xc0000000, 7, 0, 3, 0, 0);
        HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, 0, "ntemu-range-ready");
        if (!LockFileEx(owner, 3, 0, 8, 0, &r) || !SetEvent(ready)) test_fail("child lock\n", 2);
        WaitForSingleObject(OpenEventA(EVENT_ALL_ACCESS, 0, "ntemu-range-stop"), 10000);
        ExitProcess(0);
    }
    HANDLE h = CreateFileA(path, 0xc0000000, 7, 0, 2, 0x40000000, 0);
    // Warm the no-lock path on an independent open before a remote exclusive grant.
    HANDLE writer = CreateFileA(path, 0xc0000000, 7, 0, 3, 0, 0);
    DWORD written;
    if (writer == INVALID_HANDLE_VALUE || !WriteFile(writer, "a", 1, &written, 0) || written != 1 ||
        !WriteFile(writer, "b", 1, &written, 0) || written != 1) test_fail("warm write\n", 8);
    HANDLE ready = CreateEventA(0, 1, 0, "ntemu-range-ready");
    HANDLE stop = CreateEventA(0, 1, 0, "ntemu-range-stop");
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    test_sibling(cmd, sizeof(cmd), "range_wait.exe");
    if (!SetEnvironmentVariableW(L"NTEMU_RANGE_CHILD", L"1") || !CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi) ||
        WaitForSingleObject(ready, 5000)) test_fail("child start\n", 3);
    if (WriteFile(writer, "c", 1, &written, 0) || GetLastError() != 33) test_fail("remote conflict\n", 9);
    r.event = CreateEventA(0, 1, 0, 0);
    if (LockFileEx(h, 3, 0, 8, 0, &r) || GetLastError() != 33) test_fail("immediate\n", 4);
    queue(h, &r);
    if (!CancelIoEx(h, &r) || WaitForSingleObject(r.event, 5000) || r.status != 0xc0000120) test_fail("cancel\n", 5);
    queue(h, &r);
    Request second;
    test_zero(&second, sizeof(second));
    second.event = CreateEventA(0, 1, 0, 0);
    queue(h, &second);
    if (!SetEvent(stop) || WaitForSingleObject(pi.hProcess, 5000) || WaitForSingleObject(r.event, 5000) ||
        r.status || r.bytes || WaitForSingleObject(second.event, 0) != WAIT_TIMEOUT) test_fail("exit grant\n", 6);
    if (!UnlockFileEx(h, 0, 8, 0, &r) || WaitForSingleObject(second.event, 5000) || second.status ||
        !UnlockFileEx(h, 0, 8, 0, &second)) test_fail("unlock grant\n", 7);
    if (!WriteFile(writer, "d", 1, &written, 0) || written != 1) test_fail("released write\n", 10);
    CloseHandle(writer);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ready);
    CloseHandle(stop);
    CloseHandle(r.event);
    CloseHandle(second.event);
    CloseHandle(h);
    DeleteFileA(path);
    test_out("range wait ok\n");
    ExitProcess(0);
}
