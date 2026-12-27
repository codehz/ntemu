#include "win.h"

typedef struct {
    ULONG_PTR key;
    void* context;
    ULONG_PTR status;
    DWORD bytes;
} Entry;

__declspec(dllimport) HANDLE __stdcall CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL __stdcall PostQueuedCompletionStatus(HANDLE, DWORD, ULONG_PTR, void*);
__declspec(dllimport) BOOL __stdcall GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
__declspec(dllimport) BOOL __stdcall GetQueuedCompletionStatusEx(HANDLE, Entry*, DWORD, DWORD*, DWORD, BOOL);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) DWORD __stdcall NtQueryIoCompletion(HANDLE, DWORD, DWORD*, DWORD, DWORD*);
__declspec(dllimport) DWORD __stdcall NtSetIoCompletion(HANDLE, ULONG_PTR, void*, DWORD, ULONG_PTR);

static void test_wait_packet(HANDLE port) {
    HANDLE ntdll = GetModuleHandleA("ntdll.dll"), packet;
    DWORD (__stdcall *create)(HANDLE*, DWORD, void*) = GetProcAddress(ntdll, "NtCreateWaitCompletionPacket");
    DWORD (__stdcall *associate)(HANDLE, HANDLE, HANDLE, ULONG_PTR, void*, DWORD, ULONG_PTR, BYTE*) =
        GetProcAddress(ntdll, "NtAssociateWaitCompletionPacket");
    DWORD (__stdcall *cancel)(HANDLE, BYTE) = GetProcAddress(ntdll, "NtCancelWaitCompletionPacket");
    HANDLE event = CreateEventA(0, 0, 1, 0);
    if (!event || !create || !associate || !cancel || create(&packet, 1, 0)) test_fail("wait create\n", 12);
    BYTE ready = 0;
    if (cancel(packet, 1) != 0xc0000120 || associate(packet, port, event, 7, event, 0, 33, &ready) || !ready ||
        !associate(packet, port, event, 0, 0, 0, 0, 0) || cancel(packet, 0) != 0x103 || cancel(packet, 1))
        test_fail("queued cancellation\n", 13);
    DWORD bytes;
    ULONG_PTR key;
    void* ctx;
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT ||
        associate(packet, port, event, 7, event, 0, 33, &ready) || ready || cancel(packet, 0))
        test_fail("pending cancellation\n", 14);
    if (associate(packet, port, event, 91, &packet, 0, 57, 0) || !SetEvent(event) ||
        !GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) || bytes != 57 || key != 91 || ctx != &packet ||
        cancel(packet, 1) != 0xc0000120 || WaitForSingleObject(event, 0) != WAIT_TIMEOUT)
        test_fail("wait delivery\n", 15);
    if (!SetEvent(event) || associate(packet, port, event, 13, event, 0, 24, &ready) || !ready ||
        !GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 0) || key != 13 || ctx != event || bytes != 24)
        test_fail("wait reuse\n", 16);
    CloseHandle(event);
    CloseHandle(packet);
}

static DWORD __stdcall producer(void* port) {
    Sleep(20);
    if (!PostQueuedCompletionStatus(port, 123, 456, 0)) test_fail("producer failed\n", 11);
    return 0;
}

static HANDLE waiting;

static DWORD __stdcall blocked(void* port) {
    DWORD bytes;
    ULONG_PTR key;
    void* ctx = &bytes;
    SetEvent(waiting);
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 3000) || GetLastError() != 735 || ctx)
        test_fail("closed wait: expected ERROR_ABANDONED_WAIT_0\n", 17);
    return 0;
}

static DWORD __stdcall blocked_batch(void* port) {
    Entry entries[4];
    DWORD count = 0;
    SetEvent(waiting);
    if (GetQueuedCompletionStatusEx(port, entries, 4, &count, 3000, 0) || GetLastError() != 735 || count)
        test_fail("closed batch wait: expected ERROR_ABANDONED_WAIT_0\n", 23);
    return 0;
}

static void test_close_wait(void) {
    waiting = CreateEventA(0, 0, 0, 0);
    for (int i = 0; i < 8; ++i) {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0), other = 0;
        if ((i & 1) && !DuplicateHandle(GetCurrentProcess(), port, GetCurrentProcess(), &other, 0, 0, 2))
            test_fail("closed wait: duplicate\n", 18);
        HANDLE threads[6];
        for (int j = 0; j < 6; ++j) {
            threads[j] = CreateThread(0, 0, j % 2 ? blocked_batch : blocked, port, 0, 0);
            if (!threads[j] || WaitForSingleObject(waiting, 2000)) test_fail("closed wait: start\n", 19);
        }
        Sleep(10);
        if (!CloseHandle(port)) test_fail("closed wait: close\n", 20);
        HANDLE fresh = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0);
        HANDLE live = other ? other : fresh;
        if (!PostQueuedCompletionStatus(live, 1, 2, waiting) || WaitForMultipleObjects(6, threads, 1, 1000))
            test_fail("closed wait: wake\n", 21);
        DWORD bytes;
        ULONG_PTR key;
        void* ctx;
        if (!GetQueuedCompletionStatus(live, &bytes, &key, &ctx, 0) || bytes != 1 || key != 2 || ctx != waiting)
            test_fail("closed wait: stolen packet\n", 22);
        for (int j = 0; j < 6; ++j) CloseHandle(threads[j]);
        CloseHandle(fresh);
        if (other) CloseHandle(other);
    }
    CloseHandle(waiting);
}

void mainCRTStartup(void) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1), dup;
    HANDLE self = GetCurrentProcess();
    if (!port || !DuplicateHandle(self, port, self, &dup, 0, 0, 2)) test_fail("create/duplicate\n", 1);
    ULONG_PTR key = 0, wide = 0x12345678abcdef01ull;
    DWORD bytes = 0, depth = 0, length = 0;
    void* ctx = &key;
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT || ctx)
        test_fail("poll\n", 2);
    if (!PostQueuedCompletionStatus(port, 42, wide, &depth) ||
        NtSetIoCompletion(port, 9, &key, 0xc0000001, 33) ||
        !PostQueuedCompletionStatus(port, 17, 8, &length)) test_fail("post\n", 3);
    if (!CloseHandle(port) || NtQueryIoCompletion(dup, 0, &depth, 4, &length) || depth != 3 || length != 4)
        test_fail("shared depth\n", 4);
    if (!GetQueuedCompletionStatus(dup, &bytes, &key, &ctx, 0) || key != wide || bytes != 42 || ctx != &depth)
        test_fail("single packet\n", 5);
    Entry entries[4];
    DWORD count = 0;
    if (!GetQueuedCompletionStatusEx(dup, entries, 4, &count, 0, 0) || count != 2 ||
        entries[0].key != 9 || entries[0].context != &key || (DWORD)entries[0].status != 0xc0000001 ||
        entries[0].bytes != 33 || entries[1].key != 8 || entries[1].context != &length ||
        entries[1].status || entries[1].bytes != 17) test_fail("batch\n", 6);
    if (GetQueuedCompletionStatusEx(dup, entries, 4, &count, 5, 0) || GetLastError() != WAIT_TIMEOUT || count)
        test_fail("batch timeout\n", 7);
    HANDLE thread = CreateThread(0, 0, producer, dup, 0, 0);
    if (!thread || !GetQueuedCompletionStatus(dup, &bytes, &key, &ctx, 2000) || key != 456 || bytes != 123 || ctx)
        test_fail("thread wake\n", 8);
    if (WaitForSingleObject(thread, 2000) || NtQueryIoCompletion(dup, 0, &depth, 4, 0) || depth)
        test_fail("drain\n", 9);
    CloseHandle(thread);
    test_wait_packet(dup);
    CloseHandle(dup);
    test_close_wait();
    test_out("iocp ok\n");
    ExitProcess(0);
}
