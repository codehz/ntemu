#include "win.h"

typedef struct {
    ULONG_PTR status, bytes, offset;
    HANDLE event;
} Request;
__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) HANDLE CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);

static void pending(HANDLE pipe, Request* op, char* data) {
    DWORD n;
    test_zero(op, sizeof(*op));
    if (ReadFile(pipe, data, 1, &n, op) || GetLastError() != 997) test_fail("pending\n", 1);
}

static void send_byte(HANDLE writer) {
    DWORD n;
    if (!WriteFile(writer, "x", 1, &n, 0) || n != 1) test_fail("write\n", 2);
}

static void packet(HANDLE port, ULONG_PTR expected) {
    DWORD n;
    ULONG_PTR key;
    void* ctx;
    if (!GetQueuedCompletionStatus(port, &n, &key, &ctx, 5000) || n != 1 || key != expected || !ctx)
        test_fail("packet\n", 3);
}

void mainCRTStartup(void) {
    WORD digits[12];
    char data;
    Request op;
    if (GetEnvironmentVariableW(L"NTEMU_IO_READER", digits, 12)) {
        ULONG_PTR reader = 0;
        for (int i = 0; i < 10; ++i) reader = reader * 10 + digits[i] - '0';
        HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, 0, "ntemu-io-ready");
        pending((HANDLE)reader, &op, &data);
        if (!SetEvent(ready) || WaitForSingleObject((HANDLE)reader, 5000) || op.status || op.bytes != 1 || data != 'x')
            test_fail("child read\n", 4);
        pending((HANDLE)reader, &op, &data);
        if (!SetEvent(ready)) test_fail("ready\n", 5);
        WaitForSingleObject((HANDLE)reader, 10000);
        test_fail("unexpected read\n", 6);
    }
    const char* name = "\\\\.\\pipe\\ntemu-io-remote";
    HANDLE reader = CreateNamedPipeA(name, 3 | 0x40000000, 0, 1, 4096, 4096, 0, 0);
    HANDLE writer = CreateFileA(name, 0xc0000000, 0, 0, 3, 0, 0);
    HANDLE ready = CreateEventA(0, 0, 0, "ntemu-io-ready");
    HANDLE port = CreateIoCompletionPort(reader, 0, 17, 1);
    HANDLE alias, self = GetCurrentProcess();
    if (!port || !ready || !DuplicateHandle(self, reader, self, &alias, 0, 1, 2)) test_fail("setup\n", 7);
    ULONG_PTR value = (ULONG_PTR)alias;
    digits[10] = 0;
    for (int i = 9; i >= 0; --i, value /= 10) digits[i] = '0' + value % 10;
    if (!SetEnvironmentVariableW(L"NTEMU_IO_READER", digits)) test_fail("env\n", 8);
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "io_remote.exe");
    test_copy(cmd, path);
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(path, cmd, 0, 0, 1, 0, 0, 0, &si, &pi)) test_fail("spawn\n", 9);
    CloseHandle(alias);
    if (WaitForSingleObject(ready, 5000)) test_fail("first read\n", 10);
    HANDLE next = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    DWORD (*set_info)(HANDLE, void*, void*, DWORD, DWORD) = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationFile");
    ULONG_PTR binding[2] = {(ULONG_PTR)next, 29}, iosb[2];
    if (!next || !set_info || set_info(reader, iosb, binding, 16, 61)) test_fail("replace\n", 11);
    send_byte(writer);
    packet(port, 17);
    if (WaitForSingleObject(ready, 5000) || !TerminateProcess(pi.hProcess, 42) || WaitForSingleObject(pi.hProcess, 5000))
        test_fail("kill\n", 12);
    // The dead issuer must not consume the surviving reader's next byte.
    pending(reader, &op, &data);
    send_byte(writer);
    packet(next, 29);
    if (op.status || op.bytes != 1 || data != 'x') test_fail("survivor\n", 13);
    CloseHandle(reader);
    CloseHandle(writer);
    CloseHandle(ready);
    CloseHandle(port);
    CloseHandle(next);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    test_out("io remote ok\n");
    ExitProcess(0);
}
