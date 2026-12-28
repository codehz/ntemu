#include "win.h"
#define API __declspec(dllimport)
#define CHECK(call) do { if (!(call)) fail(#call, GetLastError()); } while (0)

typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint; } Status;
typedef struct { Status status; DWORD pid, flags; } ProcessStatus;
typedef struct { DWORD type, start, error; WORD *image, *group; DWORD tag; WORD *deps, *account, *display; } Config;
API DWORD GetLastError(void);
API char* GetCommandLineA(void);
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

static DWORD await_state(HANDLE service, DWORD target) {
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
            return info.pid;
        }
        if (target == RUNNING && s.state != START_PENDING) fail("starting, unexpected state", s.state);
        if (target == STOPPED && s.state != RUNNING && s.state != STOP_PENDING)
            fail("stopping, unexpected state", s.state);
        Sleep(25);
    }
    fail(target == RUNNING ? "RUNNING timeout, last state" : "STOPPED timeout, last state", info.status.state);
}

static WORD name[] = L"NtemuTestService";
static WORD display[] = L"Ntemu renamed test service";
static WORD changed[] = L"Changed by B";

static void rename_service(HANDLE service, WORD* value) {
    DWORD unchanged = 0xffffffff;
    CHECK(ChangeServiceConfigW(service, unchanged, unchanged, unchanged, 0, 0, 0, 0, 0, 0, value));
}

static void check_display(HANDLE service, WORD* expected) {
    Config* config = (Config*)buffer;
    DWORD need;
    CHECK(QueryServiceConfigW(service, config, sizeof(buffer), &need));
    ULONG_PTR offset = (ULONG_PTR)config->display - (ULONG_PTR)buffer;
    unsigned count = 1;
    while (expected[count - 1]) ++count;
    if (offset > sizeof(buffer) - count * sizeof(WORD)) fail("invalid display name offset", (DWORD)offset);
    for (unsigned i = 0; i < count; ++i)
        if (config->display[i] != expected[i]) fail("display name mismatch at index", i);
}

static void gate(const char* path) {
    test_out("ready\n");
    for (unsigned i = 0; i < 800; ++i) {
        if (GetFileAttributesA(path) != 0xffffffff) return;
        Sleep(25);
    }
    fail(path, GetLastError());
}

void mainCRTStartup(void) {
    char* cmd = GetCommandLineA();
    char mode = cmd[test_strlen(cmd) - 1]; // Single-letter argument; basic invocation ends in .exe or quote.
    HANDLE scm = OpenSCManagerW(0, 0, 3); // CONNECT | CREATE_SERVICE
    if (!scm) fail("OpenSCManagerW", GetLastError());
    if (mode == 'A') {
        HANDLE held = OpenServiceW(scm, name, 5);
        CHECK(held);
        DWORD pid = await_state(held, RUNNING);
        gate("C:\\renamed");
        check_display(held, changed);
        gate("C:\\deleted");
        if (await_state(held, RUNNING) != pid) fail("service PID changed", pid);
        if (OpenServiceW(scm, name, 4) || GetLastError() != 1060) fail("new open after B deletion", GetLastError());
        CHECK(CloseServiceHandle(held));
        CHECK(CloseServiceHandle(scm));
        ExitProcess(0);
    }
    if (mode == 'B') {
        HANDLE peer = OpenServiceW(scm, name, 0x10007);
        CHECK(peer);
        check_display(peer, display);
        ProcessStatus info;
        DWORD need;
        CHECK(QueryServiceStatusEx(peer, 0, (BYTE*)&info, sizeof(info), &need));
        if (info.status.state != STOPPED) fail("B state", info.status.state);
        if (info.pid) fail("B PID", info.pid);
        rename_service(peer, changed);
        gate("C:\\delete");
        CHECK(DeleteService(peer));
        CHECK(CloseServiceHandle(peer));
        gate("C:\\release");
        CHECK(CloseServiceHandle(scm));
        ExitProcess(0);
    }
    // DELETE | START | STOP | QUERY_STATUS | CHANGE_CONFIG | QUERY_CONFIG
    HANDLE service = CreateServiceW(scm, name, L"Ntemu test service", 0x10037, 0x10, 3, 1,
                                    L"C:\\service_pe.exe", 0, 0, 0, L"LocalSystem", 0);
    if (!service) fail("CreateServiceW", GetLastError());
    rename_service(service, display);
    check_display(service, display);

    CHECK(StartServiceW(service, 0, 0));
    await_state(service, RUNNING);
    if (mode == 'L') {
        gate("C:\\observed");
        CHECK(CloseServiceHandle(service));
        CHECK(CloseServiceHandle(scm));
        ExitProcess(0);
    }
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
