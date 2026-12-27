#include "win.h"

typedef void (__stdcall *Apc)(ULONG_PTR);
__declspec(dllimport) DWORD __stdcall QueueUserAPC(Apc, HANDLE, ULONG_PTR);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) DWORD __stdcall SleepEx(DWORD, BOOL);
__declspec(dllimport) DWORD __stdcall WaitForSingleObjectEx(HANDLE, DWORD, BOOL);
__declspec(dllimport) DWORD __stdcall WaitForMultipleObjectsEx(DWORD, HANDLE*, BOOL, DWORD, BOOL);
__declspec(dllimport) DWORD __stdcall SignalObjectAndWait(HANDLE, HANDLE, DWORD, BOOL);
__declspec(dllimport) HANDLE __stdcall CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL __stdcall GetQueuedCompletionStatusEx(HANDLE, void*, DWORD, DWORD*, DWORD, BOOL);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
#define IO_COMPLETION 0xc0
#define SELF ((HANDLE)-2)

static DWORD tid;
static volatile ULONG_PTR sequence;
static void __stdcall record(ULONG_PTR value) {
    if (GetCurrentThreadId() != tid) test_fail("wrong APC thread\n", 1);
    sequence = sequence * 10 + value;
}

static void __stdcall native(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) {
    if (a != 0x123456789abcdef0ull || b != 42 || c != 91) test_fail("APC arguments\n", 2);
    record(3);
}

static HANDLE ready, events[2];
static DWORD __stdcall waiter(void* unused) {
    tid = GetCurrentThreadId();
    SetEvent(ready);
    if (WaitForMultipleObjectsEx(2, events, 1, 2000, 1) != IO_COMPLETION || sequence != 12345678)
        test_fail("interrupt WaitAll\n", 10);
    if (WaitForSingleObject(events[0], 0)) test_fail("partial WaitAll\n", 11);
    return 0;
}

void mainCRTStartup(void) {
    HANDLE dll = GetModuleHandleA("ntdll.dll");
    DWORD (__stdcall *test)(void) = GetProcAddress(dll, "NtTestAlert");
    DWORD (__stdcall *queue)(HANDLE, void*, ULONG_PTR, ULONG_PTR, ULONG_PTR) = GetProcAddress(dll, "NtQueueApcThread");
    tid = GetCurrentThreadId();
    if (!queue || !test || !QueueUserAPC(record, SELF, 1) || !QueueUserAPC(record, SELF, 2) ||
        queue(SELF, native, 0x123456789abcdef0ull, 42, 91)) test_fail("queue APC\n", 3);
    Sleep(1);
    if (sequence || test() || sequence != 123 || test() || sequence != 123) test_fail("APC ordering\n", 4);
    DWORD (__stdcall *alert)(HANDLE) = GetProcAddress(dll, "NtAlertThread");
    DWORD (__stdcall *delay)(BYTE, long long*) = GetProcAddress(dll, "NtDelayExecution");
    long long poll = 0;
    if (!alert || !delay || alert(SELF) || delay(0, &poll) || delay(1, &poll) != 0x101 || delay(1, &poll))
        test_fail("explicit alert\n", 13);
    events[0] = CreateEventA(0, 0, 0, 0);
    events[1] = CreateEventA(0, 0, 0, 0);
    if (!QueueUserAPC(record, SELF, 4) || SleepEx(1, 0) || sequence != 123 ||
        SleepEx(0, 1) != IO_COMPLETION || sequence != 1234 || SleepEx(1, 1)) test_fail("SleepEx\n", 5);
    if (!QueueUserAPC(record, SELF, 5) || WaitForSingleObjectEx(events[0], 1000, 1) != IO_COMPLETION ||
        sequence != 12345 || WaitForSingleObjectEx(events[0], 1, 1) != WAIT_TIMEOUT) test_fail("single\n", 6);
    if (!QueueUserAPC(record, SELF, 6) || SignalObjectAndWait(events[0], events[1], 1000, 1) != IO_COMPLETION ||
        sequence != 123456) test_fail("signal wait\n", 7);
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    ULONG_PTR entry[4];
    DWORD count;
    if (!port || !QueueUserAPC(record, SELF, 7) || GetQueuedCompletionStatusEx(port, entry, 1, &count, 1000, 1) ||
        GetLastError() != IO_COMPLETION || sequence != 1234567) test_fail("IOCP alert\n", 8);
    CloseHandle(port);
    ready = CreateEventA(0, 0, 0, 0);
    HANDLE thread = CreateThread(0, 0, waiter, 0, 0, 0);
    if (!thread || WaitForSingleObject(ready, 2000)) test_fail("start waiter\n", 9);
    Sleep(10);
    if (!QueueUserAPC(record, thread, 8) || WaitForSingleObject(thread, 3000) || sequence != 12345678)
        test_fail("wake waiter\n", 12);
    CloseHandle(thread);
    CloseHandle(ready);
    CloseHandle(events[0]);
    CloseHandle(events[1]);
    test_out("apc ok\n");
    ExitProcess(0);
}
