#include "win.h"
#define API __declspec(dllimport)
#define CHECK(call) do { if (!(call)) fail(#call, GetLastError()); } while (0)

typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint; } Status;
typedef struct { Status status; DWORD pid, flags; } ProcessStatus;
typedef struct { DWORD type, start, error; WORD *image, *group; DWORD tag; WORD *deps, *account, *display; } Config;
API DWORD GetLastError(void);
API HANDLE OpenSCManagerW(WORD*, WORD*, DWORD);
API HANDLE CreateServiceW(HANDLE, WORD*, WORD*, DWORD, DWORD, DWORD, DWORD, WORD*, WORD*, DWORD*, WORD*, WORD*, WORD*);
API BOOL ChangeServiceConfigW(HANDLE, DWORD, DWORD, DWORD, WORD*, WORD*, DWORD*, WORD*, WORD*, WORD*, WORD*);
API BOOL QueryServiceConfigW(HANDLE, Config*, DWORD, DWORD*);
API BOOL StartServiceW(HANDLE, DWORD, WORD**);
API BOOL QueryServiceStatusEx(HANDLE, DWORD, BYTE*, DWORD, DWORD*);
API BOOL ControlService(HANDLE, DWORD, Status*);
API BOOL DeleteService(HANDLE);
API HANDLE OpenServiceW(HANDLE, WORD*, DWORD);
API BOOL CloseServiceHandle(HANDLE);

enum { STOPPED = 1, START_PENDING, STOP_PENDING, RUNNING };
static ULONG_PTR buffer[1024];

static __declspec(noreturn) void fail(const char* what, DWORD code) {
    char digits[11];
    char* p = digits + 10;
    *p = 0;
    do {
        *--p = '0' + code % 10;
        code /= 10;
    } while (code);
    test_out("service_client: ");
    test_out(what);
    test_out(": ");
    test_out(p);
    test_fail("\n", 1);
}

static void await_state(HANDLE service, DWORD target) {
    ProcessStatus info;
    DWORD need;
    for (unsigned i = 0; i < 200; ++i) {
        CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&info, sizeof(info), &need));
        Status s = info.status;
        if (s.state == STOPPED && s.exit) fail("service exit code", s.exit);
        if (s.state == target) {
            if (s.type != 0x10) fail("unexpected service type", s.type);
            if (target == RUNNING && !(s.controls & 1)) fail("STOP not accepted, controls", s.controls);
            if ((target == RUNNING) != (info.pid != 0)) fail("unexpected service PID", info.pid);
            return;
        }
        if (target == RUNNING && s.state != START_PENDING) fail("starting, unexpected state", s.state);
        if (target == STOPPED && s.state != RUNNING && s.state != STOP_PENDING)
            fail("stopping, unexpected state", s.state);
        Sleep(25);
    }
    fail(target == RUNNING ? "RUNNING timeout, last state" : "STOPPED timeout, last state", info.status.state);
}

void mainCRTStartup(void) {
    WORD* name = L"NtemuTestService";
    static WORD display[] = L"Ntemu renamed test service";
    HANDLE scm = OpenSCManagerW(0, 0, 3); // CONNECT | CREATE_SERVICE
    if (!scm) fail("OpenSCManagerW", GetLastError());
    // DELETE | START | STOP | QUERY_STATUS | CHANGE_CONFIG | QUERY_CONFIG
    HANDLE service = CreateServiceW(scm, name, L"Ntemu test service", 0x10037, 0x10, 3, 1,
                                    L"C:\\service_pe.exe", 0, 0, 0, L"LocalSystem", 0);
    if (!service) fail("CreateServiceW", GetLastError());
    DWORD unchanged = 0xffffffff;
    CHECK(ChangeServiceConfigW(service, unchanged, unchanged, unchanged, 0, 0, 0, 0, 0, 0, display));
    Config* config = (Config*)buffer;
    DWORD need;
    CHECK(QueryServiceConfigW(service, config, sizeof(buffer), &need));
    ULONG_PTR offset = (ULONG_PTR)config->display - (ULONG_PTR)buffer;
    if (offset > sizeof(buffer) - sizeof(display)) fail("invalid display name offset", (DWORD)offset);
    for (unsigned i = 0; i < sizeof(display) / sizeof(WORD); ++i)
        if (config->display[i] != display[i]) fail("display name mismatch at index", i);

    CHECK(StartServiceW(service, 0, 0));
    await_state(service, RUNNING);
    if (StartServiceW(service, 0, 0) || GetLastError() != 1056) fail("duplicate start", GetLastError());
    HANDLE observer = OpenServiceW(scm, name, 4);
    CHECK(observer);
    Status reply;
    if (ControlService(observer, 1, &reply) || GetLastError() != 5) fail("unauthorized stop", GetLastError());
    CHECK(ControlService(service, 1, &reply));
    await_state(observer, STOPPED);
    CHECK(DeleteService(service));
    CHECK(CloseServiceHandle(service));
    if (OpenServiceW(scm, name, 4) || GetLastError() != 1072) fail("not marked for deletion", GetLastError());
    CHECK(CloseServiceHandle(observer));
    for (unsigned i = 0; ; ++i) {
        HANDLE found = OpenServiceW(scm, name, 4);
        if (found) {
            CHECK(CloseServiceHandle(found));
            fail("deleted service still opens", 0);
        }
        DWORD error = GetLastError();
        if (error == 1060) break; // ERROR_SERVICE_DOES_NOT_EXIST
        if (error != 1072 || i == 100) fail("OpenServiceW after deletion", error);
        Sleep(25); // Dispatcher may still be exiting while marked for deletion.
    }
    CHECK(CloseServiceHandle(scm));
    test_out("service_pe ok\n");
    ExitProcess(0);
}
