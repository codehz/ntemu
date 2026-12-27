// A pending pipe read must complete through the native ntdll pool's IOCP.
#include "win.h"

typedef void (__stdcall *IoCallback)(void*, void*, void*, DWORD, ULONG_PTR, HANDLE);
__declspec(dllimport) HANDLE __stdcall CreateThreadpoolIo(HANDLE, IoCallback, void*, void*);
__declspec(dllimport) void __stdcall StartThreadpoolIo(HANDLE);
__declspec(dllimport) void __stdcall WaitForThreadpoolIoCallbacks(HANDLE, BOOL);
__declspec(dllimport) void __stdcall CloseThreadpoolIo(HANDLE);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) BOOL __stdcall CancelIoEx(HANDLE, void*);

static HANDLE done, io;
static DWORD owner;
static volatile DWORD calls;
static ULONG_PTR ov[4];
static char buffer[2];

static void __stdcall completed(void* instance, void* context, void* request, DWORD error, ULONG_PTR bytes, HANDLE item) {
    if (!instance || item != io || context != done || request != ov || GetCurrentThreadId() == owner)
        test_fail("pool I/O arguments\n", 5);
    if (calls) {
        if (error != 995 || bytes || (DWORD)ov[0] != 0xc0000120 || ov[1]) test_fail("pool I/O cancellation\n", 8);
    } else if (error || bytes != 2 || ov[0] || ov[1] != 2 || buffer[0] != 'i' || buffer[1] != 'o')
        test_fail("pool I/O result\n", 6);
    ++calls;
    SetEvent(done);
}

void mainCRTStartup(void) {
    char name[] = "\\\\.\\pipe\\nt-pool-00000000";
    owner = GetCurrentThreadId();
    for (int i = 0; i < 8; ++i) name[sizeof(name)-2-i] = "0123456789abcdef"[(owner >> (4*i)) & 15];
    HANDLE reader = CreateNamedPipeA(name, 0x40000003, 0, 1, 4096, 4096, 0, 0);
    HANDLE writer = CreateFileA(name, 0xc0000000, 0, 0, 3, 0, 0);
    done = CreateEventA(0, 0, 0, 0);
    if (!done || reader == INVALID_HANDLE_VALUE || writer == INVALID_HANDLE_VALUE) test_fail("pool pipe\n", 1);
    io = CreateThreadpoolIo(reader, completed, done, 0);
    if (!io) test_fail("pool I/O create\n", 2);
    StartThreadpoolIo(io);
    DWORD n;
    if (ReadFile(reader, buffer, 2, &n, ov) || GetLastError() != 997 || calls) test_fail("pool I/O pending\n", 3);
    if (!WriteFile(writer, "io", 2, &n, 0) || n != 2 || WaitForSingleObject(done, 2000))
        test_fail("pool I/O timeout\n", 4);
    WaitForThreadpoolIoCallbacks(io, 0);
    if (calls != 1) test_fail("pool I/O count\n", 7);
    test_zero(ov, sizeof(ov));
    StartThreadpoolIo(io);
    if (ReadFile(reader, buffer, 2, &n, ov) || GetLastError() != 997 || !CancelIoEx(reader, ov) ||
        WaitForSingleObject(done, 2000)) test_fail("pool cancel timeout\n", 9);
    WaitForThreadpoolIoCallbacks(io, 0);
    if (calls != 2) test_fail("pool cancel count\n", 10);
    CloseThreadpoolIo(io);
    CloseHandle(writer);
    CloseHandle(reader);
    CloseHandle(done);
    test_out("pool io ok\n");
    ExitProcess(0);
}
