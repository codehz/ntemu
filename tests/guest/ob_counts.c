// Win11 x64 raw HandleCount/PointerCount (minipc, NtQueryObject class 0):
// unnamed event 1/32769, repeat 1/32768, query duplicate 2/65536,
// close duplicate and query original 1/32767. Handle lookups consume cached
// references (32767 bias); named objects also carry a directory reference.
// Test logical counts instead: handles + query pin + outstanding I/O pins.
#include "win.h"

static DWORD (__stdcall *query)(HANDLE, DWORD, void*, DWORD, DWORD*);
static DWORD (__stdcall *last_error)(void);
static BOOL (__stdcall *cancel)(HANDLE, void*);
static HANDLE (__stdcall *section)(HANDLE, void*, DWORD, DWORD, DWORD, LPCSTR);
static void* (__stdcall *map)(HANDLE, DWORD, DWORD, DWORD, ULONG_PTR);
static BOOL (__stdcall *unmap)(const void*);

static void counts(HANDLE h, DWORD handles, DWORD pointers, DWORD code) {
    DWORD basic[14], size;
    if (query(h, 0, basic, sizeof(basic), &size) || size != sizeof(basic) ||
        basic[2] != handles || basic[3] != pointers)
        test_fail("ob_counts: basic information mismatch\n", code);
}

// Named pagefile section: 1/32770 -> mapped 1/32768 -> unmapped 1/32767.
// The view holds the backing store, not the section object or its name.
static void views(void) {
    const char* name = "ntemu-ob-counts-section";
    HANDLE h = section(INVALID_HANDLE_VALUE, 0, 4, 0, 4096, name);
    counts(h, 1, 2, 10);
    volatile DWORD* first = map(h, 2, 0, 0, 4096);
    void* second = map(h, 2, 0, 0, 4096);
    if (!first || !second) test_fail("ob_counts: map\n", 11);
    *first = 123;
    counts(h, 1, 2, 12);
    if (!unmap(second)) test_fail("ob_counts: unmap\n", 13);
    counts(h, 1, 2, 14);
    if (!CloseHandle(h)) test_fail("ob_counts: close section\n", 15);
    HANDLE fresh = section(INVALID_HANDLE_VALUE, 0, 4, 0, 4096, name);
    volatile DWORD* replacement = map(fresh, 2, 0, 0, 4096);
    if (!replacement || *replacement || *first != 123) test_fail("ob_counts: section name retained\n", 16);
    counts(fresh, 1, 2, 17);
    if (!unmap((void*)first) || !unmap((void*)replacement)) test_fail("ob_counts: release views\n", 18);
    counts(fresh, 1, 2, 19);
    CloseHandle(fresh);
}

static const char event_name[] = "ntemu-ob-counts-io";
static const char ready_name[] = "ntemu-ob-counts-ready";

// Server 1/32769 -> pending 1/32768 -> cancel + event wait 1/32765.
// Previously queried event 1/32767 -> pending 1/32766 -> waited 1/32763.
// Each pending lookup keeps its reference until the request completes.
static void pending(HANDLE event, HANDLE ready) {
    const char* name = "\\\\.\\pipe\\ntemu-ob-counts";
    HANDLE server = CreateNamedPipeA(name, 0x40000003, 0, 1, 4096, 4096, 0, 0);
    HANDLE client = CreateFileA(name, 0xc0000000, 0, 0, 3, 0, 0);
    if (server == INVALID_HANDLE_VALUE || client == INVALID_HANDLE_VALUE) test_fail("ob_counts: pipe\n", 20);
    counts(server, 1, 2, 21);
    struct {
        volatile ULONG_PTR status, bytes;
        DWORD offset, high;
        HANDLE event;
    } ov;
    test_zero(&ov, sizeof(ov));
    ov.event = event;
    char byte;
    DWORD n;
    if (ReadFile(server, &byte, 1, &n, &ov) || last_error() != 997) test_fail("ob_counts: pending read\n", 22);
    counts(server, 1, 3, 23);
    counts(client, 1, 2, 24);
    if (ready) {
        if (!SetEvent(ready)) test_fail("ob_counts: signal\n", 25);
        Sleep(10000);
        test_fail("ob_counts: not terminated\n", 26);
    }
    counts(event, 1, 3, 27);
    if (!cancel(server, &ov) || WaitForSingleObject(event, 3000) || (DWORD)ov.status != 0xc0000120)
        test_fail("ob_counts: cancellation\n", 28);
    counts(server, 1, 2, 29);
    counts(event, 1, 2, 30);
    CloseHandle(client);
    CloseHandle(server);
}

static void rundown(void) {
    HANDLE event = CreateEventA(0, 1, 0, event_name);
    HANDLE ready = CreateEventA(0, 1, 0, ready_name);
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "ob_counts.exe");
    test_copy(cmd, path);
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!event || !ready || !SetEnvironmentVariableW(L"NTEMU_OB_COUNTS_CHILD", L"1") ||
        !CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi) || WaitForSingleObject(ready, 5000))
        test_fail("ob_counts: child startup\n", 31);
    counts(event, 2, 4, 32);
    if (!CloseHandle(ready) || !TerminateProcess(pi.hProcess, 42) || WaitForSingleObject(pi.hProcess, 3000))
        test_fail("ob_counts: terminate\n", 33);
    counts(event, 1, 2, 34);
    if (OpenEventA(EVENT_ALL_ACCESS, 0, ready_name) || last_error() != 2 || !CloseHandle(event) ||
        OpenEventA(EVENT_ALL_ACCESS, 0, event_name) || last_error() != 2)
        test_fail("ob_counts: leaked event name\n", 35);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

void mainCRTStartup(void) {
    void* kernel = GetModuleHandleA("kernel32.dll");
    query = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    last_error = GetProcAddress(kernel, "GetLastError");
    cancel = GetProcAddress(kernel, "CancelIoEx");
    section = GetProcAddress(kernel, "CreateFileMappingA");
    map = GetProcAddress(kernel, "MapViewOfFile");
    unmap = GetProcAddress(kernel, "UnmapViewOfFile");
    if (!query || !last_error || !cancel || !section || !map || !unmap) test_fail("ob_counts: exports\n", 1);
    WORD env[2];
    if (GetEnvironmentVariableW(L"NTEMU_OB_COUNTS_CHILD", env, 2)) {
        HANDLE event = OpenEventA(EVENT_ALL_ACCESS, 0, event_name);
        HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, 0, ready_name);
        if (!event || !ready) test_fail("ob_counts: child events\n", 2);
        pending(event, ready);
    }
    HANDLE event = CreateEventA(0, 1, 0, 0), dup, self = GetCurrentProcess();
    counts(event, 1, 2, 3);
    counts(event, 1, 2, 4);
    if (!DuplicateHandle(self, event, self, &dup, 0, 0, 2)) test_fail("ob_counts: duplicate\n", 5);
    counts(dup, 2, 3, 6);
    if (!CloseHandle(dup)) test_fail("ob_counts: close duplicate\n", 7);
    counts(event, 1, 2, 8);
    pending(event, 0);
    CloseHandle(event);
    views();
    rundown();
    test_out("ob_counts ok\n");
    ExitProcess(0);
}
