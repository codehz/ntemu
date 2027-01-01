#include "win.h"

// A demand-start, own-process Windows service. The dispatcher connects normally;
// only the transition from START_PENDING to RUNNING waits for the test driver.
typedef struct { WORD *name; void (__stdcall *main)(DWORD, WORD**); } Entry;
typedef struct { DWORD type, state, controls, error, specific, checkpoint, hint; } Status;
typedef struct { Status status; DWORD pid, flags; } ProcessStatus;
typedef DWORD (__stdcall *Handler)(DWORD, DWORD, void*, void*);
#define API __declspec(dllimport)
API DWORD GetLastError(void);
API DWORD GetCurrentProcessId(void);
API char* GetCommandLineA(void);
API BOOL StartServiceCtrlDispatcherW(Entry*);
API HANDLE RegisterServiceCtrlHandlerExW(WORD*, Handler, void*);
API BOOL SetServiceStatus(HANDLE, Status*);
API HANDLE OpenSCManagerW(WORD*, WORD*, DWORD);
API HANDLE CreateServiceW(HANDLE, WORD*, WORD*, DWORD, DWORD, DWORD, DWORD, WORD*, WORD*, DWORD*, WORD*, WORD*, WORD*);
API HANDLE OpenServiceW(HANDLE, WORD*, DWORD);
API BOOL StartServiceW(HANDLE, DWORD, WORD**);
API BOOL QueryServiceStatusEx(HANDLE, DWORD, BYTE*, DWORD, DWORD*);
API BOOL DeleteService(HANDLE);
API BOOL CloseServiceHandle(HANDLE);
#define CHECK(x) do { if (!(x)) test_fail("gate: " #x "\n", GetLastError()); } while (0)

static WORD name[] = L"NtemuLifecycleGate";
enum { STOPPED = 1, START_PENDING, STOP_PENDING, RUNNING };

static DWORD __stdcall control(DWORD code, DWORD type, void* data, void* context) {
    (void)type;
    (void)data;
    (void)context;
    return code == 4 ? 0 : 120; // INTERROGATE
}

static void await(const char* path) {
    for (unsigned i = 0; GetFileAttributesA(path) == 0xffffffff; ++i) {
        if (i == 2000) ExitProcess(1460);
        Sleep(10);
    }
}

static void __stdcall service_main(DWORD argc, WORD** argv) {
    (void)argc;
    (void)argv;
    HANDLE registration = RegisterServiceCtrlHandlerExW(name, control, 0);
    CHECK(registration);
    Status status = {0x10, START_PENDING, 0, 0, 0, 1, 20000};
    CHECK(SetServiceStatus(registration, &status));
    DWORD pid = GetCurrentProcessId(), written;
    HANDLE file = CreateFileA("C:\\gate.pid", 0x40000000, 0, 0, 1, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(file, &pid, sizeof(pid), &written, 0) && written == sizeof(pid));
    CHECK(CloseHandle(file));
    await("C:\\gate.release");
    status.state = RUNNING;
    status.checkpoint = status.hint = 0;
    CHECK(SetServiceStatus(registration, &status));
    await("C:\\gate.stop");
    status.state = STOPPED;
    CHECK(SetServiceStatus(registration, &status));
}

static void number(DWORD n) {
    char digits[11], *p = digits + 10;
    *p = 0;
    do { *--p = '0' + n % 10; n /= 10; } while (n);
    test_out(p);
}

static void client(char mode) {
    HANDLE scm = OpenSCManagerW(0, 0, mode == 'C' ? 3 : 1);
    CHECK(scm);
    HANDLE service = mode == 'C' ?
        CreateServiceW(scm, name, name, 4, 0x10, 3, 1, L"C:\\gate-service.exe", 0, 0, 0, L"LocalSystem", 0) :
        OpenServiceW(scm, name, mode == 'D' ? 0x10000 : mode == 'S' ? 0x14 : 4);
    CHECK(service);
    if (mode == 'D') {
        CHECK(DeleteService(service));
    } else {
        if (mode == 'S') {
            DWORD error = StartServiceW(service, 0, 0) ? 0 : GetLastError();
            test_out("start=");
            number(error);
            test_out(" ");
        }
        ProcessStatus info;
        DWORD needed;
        CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&info, sizeof(info), &needed));
        test_out("state=");
        number(info.status.state);
        test_out(" pid=");
        number(info.pid);
        test_out(" exit=");
        number(info.status.error);
        test_out("\n");
    }
    CHECK(CloseServiceHandle(service));
    CHECK(CloseServiceHandle(scm));
}

void mainCRTStartup(void) {
    char* cmd = GetCommandLineA(), *end = cmd;
    while (*end) ++end;
    if (end - cmd >= 3 && end[-3] == ' ' && end[-2] == '-') {
        client(end[-1]);
    } else {
        static Entry table[] = {{name, service_main}, {0, 0}};
        CHECK(StartServiceCtrlDispatcherW(table));
    }
    ExitProcess(0);
}
