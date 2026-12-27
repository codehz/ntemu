#include "win.h"

typedef void (__stdcall *Apc)(ULONG_PTR);
__declspec(dllimport) DWORD __stdcall QueueUserAPC(Apc, HANDLE, ULONG_PTR);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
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

void mainCRTStartup(void) {
    HANDLE dll = GetModuleHandleA("ntdll.dll");
    DWORD (__stdcall *test)(void) = GetProcAddress(dll, "NtTestAlert");
    DWORD (__stdcall *queue)(HANDLE, void*, ULONG_PTR, ULONG_PTR, ULONG_PTR) = GetProcAddress(dll, "NtQueueApcThread");
    tid = GetCurrentThreadId();
    if (!queue || !test || !QueueUserAPC(record, SELF, 1) || !QueueUserAPC(record, SELF, 2) ||
        queue(SELF, native, 0x123456789abcdef0ull, 42, 91)) test_fail("queue APC\n", 3);
    Sleep(1);
    if (sequence || test() || sequence != 123 || test() || sequence != 123) test_fail("APC ordering\n", 4);
    test_out("apc ok\n");
    ExitProcess(0);
}
