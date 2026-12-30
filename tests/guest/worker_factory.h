#include "win.h"

typedef struct {
    long long timeout, retry, idle;
    BYTE paused, timer, queued, may_create, creating, inserted, shutdown, pad;
    DWORD bindings, minimum, maximum, pending, waiting, total, releases;
    long long wait_goal;
    ULONG_PTR routine, parameter, pid, reserve, commit;
    DWORD last_status;
} FactoryInfo;
_Static_assert(sizeof(FactoryInfo) == 120, "factory ABI");

typedef struct { ULONG_PTR key, context, status, bytes; } Packet;
__declspec(dllimport) HANDLE __stdcall CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL __stdcall PostQueuedCompletionStatus(HANDLE, DWORD, ULONG_PTR, void*);
__declspec(dllimport) DWORD __stdcall NtQueryIoCompletion(HANDLE, DWORD, DWORD*, DWORD, DWORD*);
static DWORD (__stdcall *create_factory)(HANDLE*, DWORD, void*, HANDLE, HANDLE, DWORD (*)(void*), void*, DWORD, ULONG_PTR, ULONG_PTR);
static DWORD (__stdcall *set_factory)(HANDLE, DWORD, void*, DWORD);
static DWORD (__stdcall *query_factory)(HANDLE, DWORD, void*, DWORD, DWORD*);
static DWORD (__stdcall *shutdown_factory)(HANDLE, DWORD*);
static DWORD (__stdcall *ready)(HANDLE);
static DWORD (__stdcall *take)(HANDLE, Packet*, DWORD, DWORD*, void*);
static DWORD (__stdcall *release_worker)(HANDLE);
static HANDLE factory, port;

static void configure(DWORD cls, DWORD value) {
    if (set_factory(factory, cls, &value, sizeof(value))) test_fail("factory set\n", 2);
}

static FactoryInfo snapshot(void) {
    FactoryInfo info;
    DWORD length;
    if (query_factory(factory, 7, &info, sizeof(info), &length) || length != sizeof(info))
        test_fail("factory query\n", 3);
    return info;
}

static void start_factory(DWORD (*worker)(void*), DWORD maximum) {
    HANDLE dll = GetModuleHandleA("ntdll.dll");
    create_factory = GetProcAddress(dll, "NtCreateWorkerFactory");
    set_factory = GetProcAddress(dll, "NtSetInformationWorkerFactory");
    query_factory = GetProcAddress(dll, "NtQueryInformationWorkerFactory");
    shutdown_factory = GetProcAddress(dll, "NtShutdownWorkerFactory");
    ready = GetProcAddress(dll, "NtWorkerFactoryWorkerReady");
    take = GetProcAddress(dll, "NtWaitForWorkViaWorkerFactory");
    release_worker = GetProcAddress(dll, "NtReleaseWorkerFactoryWorker");
    port = CreateIoCompletionPort((HANDLE)-1, 0, 0, 2);
    if (!port || !create_factory || !set_factory || !query_factory || !shutdown_factory || !ready || !take ||
        !release_worker || create_factory(&factory, 0xf00ff, 0, port, (HANDLE)-1, worker, &port, maximum, 0, 0))
        test_fail("factory create\n", 1);
}
