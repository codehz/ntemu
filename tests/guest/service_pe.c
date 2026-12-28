#include "win.h"
#define API __declspec(dllimport)

typedef struct { WORD *name; void (__stdcall *main)(DWORD, WORD**); } Entry;
typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint; } Status;
typedef DWORD (__stdcall *Handler)(DWORD, DWORD, void*, void*);
API DWORD GetLastError(void);
API BOOL StartServiceCtrlDispatcherW(Entry*);
API HANDLE RegisterServiceCtrlHandlerExW(WORD*, Handler, void*);
API BOOL SetServiceStatus(HANDLE, Status*);

enum { STOPPED = 1, START_PENDING, STOP_PENDING, RUNNING };
static WORD name[] = L"NtemuTestService";
static HANDLE registration;

static void report(DWORD state, DWORD error, const char* failure) {
    DWORD pending = state == START_PENDING || state == STOP_PENDING;
    Status status = {0x10, state, state == RUNNING, error, 0, pending, pending ? 5000 : 0};
    if (!SetServiceStatus(registration, &status)) test_fail(failure, GetLastError());
}

static DWORD __stdcall control(DWORD code, DWORD type, void* data, void* event) {
    (void)type;
    (void)data;
    if (code == 4) return 0; // INTERROGATE
    if (code != 1) return 120; // ERROR_CALL_NOT_IMPLEMENTED
    report(STOP_PENDING, 0, "service_pe: STOP_PENDING failed\n");
    BOOL stuck = GetFileAttributesA("C:\\stuck") != 0xffffffff;
    HANDLE marker = CreateFileA("C:\\stop.marker", 0x40000000, 0, 0, 2, 0, 0);
    DWORD written;
    if (marker == INVALID_HANDLE_VALUE || !WriteFile(marker, stuck ? "stuck" : "grace", 5, &written, 0) ||
        written != 5 || !CloseHandle(marker)) test_fail("service_pe: STOP marker failed\n", 1);
    if (stuck) return 0; // Leave service_main blocked in STOP_PENDING until forced teardown.
    if (!SetEvent(event)) return GetLastError();
    return 0;
}

static void __stdcall service_main(DWORD argc, WORD** argv) {
    (void)argc;
    (void)argv;
    HANDLE event = CreateEventA(0, 1, 0, 0);
    if (!event) test_fail("service_pe: CreateEvent failed\n", GetLastError());
    registration = RegisterServiceCtrlHandlerExW(name, control, event);
    if (!registration) test_fail("service_pe: RegisterServiceCtrlHandlerExW failed\n", GetLastError());
    report(START_PENDING, 0, "service_pe: START_PENDING failed\n");
    report(RUNNING, 0, "service_pe: RUNNING failed\n");
    DWORD result = WaitForSingleObject(event, 60000);
    DWORD error = result == 0xffffffff ? GetLastError() : result;
    CloseHandle(event);
    if (error) test_out("service_pe: stop event wait failed or timed out\n");
    report(STOPPED, error, "service_pe: STOPPED failed\n");
}

void mainCRTStartup(void) {
    static Entry table[] = {{name, service_main}, {0, 0}};
    if (!StartServiceCtrlDispatcherW(table))
        test_fail("service_pe: StartServiceCtrlDispatcherW failed\n", GetLastError());
    ExitProcess(0);
}
