#include "win.h"
#define API __declspec(dllimport)
#define CHECK(call) do { if (!(call)) fail(#call, GetLastError()); } while (0)

typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint; } Status;
typedef struct { Status status; DWORD pid, flags; } ProcessStatus;
typedef struct { DWORD type, start, error; WORD *image, *group; DWORD tag; WORD *deps, *account, *display; } Config;
API DWORD GetLastError(void);
API DWORD GetCurrentProcessId(void);
API BOOL ProcessIdToSessionId(DWORD, DWORD*);
API DWORD WTSGetActiveConsoleSessionId(void);
API BOOL OpenProcessToken(HANDLE, DWORD, HANDLE*);
API BOOL GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);
ULONG_PTR __readgsqword(DWORD);
#pragma intrinsic(__readgsqword)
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
API HANDLE LoadLibraryA(const char*);
API BOOL EqualSid(void*, void*);
API DWORD GetLengthSid(void*);
API void SetLastError(DWORD);

enum { STOPPED = 1, START_PENDING, STOP_PENDING, RUNNING };
static ULONG_PTR buffer[1024];

static void print_number(DWORD code) {
    char digits[11];
    char* p = digits + 10;
    *p = 0;
    do {
        *--p = '0' + code % 10;
        code /= 10;
    } while (code);
    test_out(p);
}

static __declspec(noreturn) void fail(const char* what, DWORD code) {
    test_out("service_client: ");
    test_out(what);
    test_out(": ");
    print_number(code);
    test_fail("\n", 1);
}

static void prepare_logon_result(void) {
    // Keep the desktop DACL; the service's default denies desktop reads.
    HANDLE file = CreateFileA("C:\\service.logon", 0x40000000, 0, 0, 1, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
}

static void check_console_logon(DWORD service_pid) {
    HANDLE token;
    DWORD session, size;
    CHECK(OpenProcessToken(GetCurrentProcess(), 8 /* TOKEN_QUERY */, &token));
    CHECK(GetTokenInformation(token, 12 /* TokenSessionId */, &session, sizeof(session), &size));
    CHECK(size == sizeof(session) && session == WTSGetActiveConsoleSessionId());

    typedef BOOL (__stdcall *QueryUserToken)(DWORD, HANDLE*);
    HANDLE dll = LoadLibraryA("WTSAPI32.DLL");
    CHECK(dll);
    QueryUserToken query = (QueryUserToken)GetProcAddress(dll, "WTSQueryUserToken");
    CHECK(query);
    HANDLE denied = 0;
    SetLastError(0);
    if (query(session, &denied) || denied) fail("desktop WTSQueryUserToken returned a token", session);
    DWORD error = GetLastError();
    if (error != 5 && error != 1314) fail("desktop WTSQueryUserToken expected access or privilege denial", error);

    // Compare the running service's result with our primary token, not a fixed account or token ID.
    struct { BYTE* sid; DWORD attributes; BYTE storage[72]; } user;
    ULONG_PTR stats[7];
    CHECK(GetTokenInformation(token, 1 /* TokenUser */, &user, sizeof(user), &size));
    CHECK(GetTokenInformation(token, 10 /* TokenStatistics */, stats, sizeof(stats), &size));
    CHECK(size == sizeof(stats) && stats[1]);
    CHECK(CloseHandle(token));

    struct { ULONG_PTR auth_id; DWORD pid; BYTE sid[68]; } logon;
    HANDLE file = CreateFileA("C:\\service.logon", 0x80000000, 0, 0, 3, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(ReadFile(file, &logon, sizeof(logon), &size, 0));
    CHECK(CloseHandle(file));
    CHECK(DeleteFileA("C:\\service.logon"));
    CHECK(size == sizeof(logon) && logon.pid == service_pid);
    CHECK(logon.auth_id == stats[1]);
    CHECK(logon.sid[1] <= 15 && GetLengthSid(user.sid) == GetLengthSid(logon.sid));
    CHECK(EqualSid(user.sid, logon.sid));
}

static void check_sessions(DWORD service_pid) {
    BYTE* peb = (BYTE*)__readgsqword(0x60);
    DWORD session = *(DWORD*)(peb + 0x2c0);
    if (session != 1) fail("console PEB session", session);
    typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);
    Query query = (Query)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    session = ~0u;
    CHECK(query);
    DWORD status = query(GetCurrentProcess(), 24, &session, sizeof(session), 0);
    if (status) fail("NtQueryInformationProcess(ProcessSessionInformation)", status);
    if (session != 1) fail("ProcessSessionInformation", session);
    session = WTSGetActiveConsoleSessionId();
    if (session != 1) fail("active console session", session);
    HANDLE token;
    DWORD size;
    CHECK(OpenProcessToken(GetCurrentProcess(), 8 /* TOKEN_QUERY */, &token));
    session = ~0u;
    CHECK(GetTokenInformation(token, 12 /* TokenSessionId */, &session, sizeof(session), &size));
    if (size != sizeof(session) || session != 1) fail("console token session", session);
    CHECK(CloseHandle(token));
    DWORD pid = GetCurrentProcessId();
    if (pid == service_pid) fail("service reported client PID", pid);
    session = ~0u;
    CHECK(ProcessIdToSessionId(pid, &session));
    if (session != 1) fail("current process session", session);
    CHECK(ProcessIdToSessionId(service_pid, &session));
    if (session != 0) fail("remote service session", session);
}

static void check_events(BOOL shared) {
    const char* global_name = shared ? "Global\\NtemuSharedPE" : "Global\\NtemuServiceShared";
    const char* local_name = shared ? "Local\\NtemuSharedPEPrivate" : "Local\\NtemuServicePrivate";
    CHECK(!OpenEventA(EVENT_ALL_ACCESS, 0, global_name) && GetLastError() == 5);
    HANDLE global = OpenEventA(0x100000, 0, global_name);
    CHECK(global);
    CHECK(WaitForSingleObject(global, 0) == WAIT_OBJECT_0);
    CHECK(CloseHandle(global));

    // A live, signaled service-local event must not prevent a fresh console-local creation.
    if (OpenEventA(EVENT_ALL_ACCESS, 0, local_name) || GetLastError() != 2)
        fail("service Local event visible or unexpected open error", GetLastError());
    HANDLE local = CreateEventA(0, 1, 0, local_name);
    CHECK(local);
    CHECK(WaitForSingleObject(local, 0) == WAIT_TIMEOUT);
    HANDLE plain = OpenEventA(EVENT_ALL_ACCESS, 0, local_name + 6); // Skip Local\\ prefix.
    CHECK(plain);
    CHECK(WaitForSingleObject(plain, 0) == WAIT_TIMEOUT);
    CHECK(SetEvent(local));
    CHECK(WaitForSingleObject(plain, 0) == WAIT_OBJECT_0);
    CHECK(CloseHandle(plain));
    CHECK(CloseHandle(local));
}

static DWORD await_state(HANDLE service, DWORD target, DWORD expect_type) {
    ProcessStatus info;
    DWORD need;
    for (unsigned i = 0; i < 200; ++i) {
        CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&info, sizeof(info), &need));
        Status s = info.status;
        if (s.state == STOPPED && s.exit == 1066) fail("service-specific exit code", s.specific);
        if (s.state == STOPPED && s.exit) fail("service exit code", s.exit);
        if (s.state == target) {
            if (s.type != expect_type) fail("unexpected service type", s.type);
            if (target == RUNNING && (s.controls & 5) != 5) fail("STOP/SHUTDOWN not accepted", s.controls);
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

typedef BOOL (__stdcall *WaitServiceStateFn)(HANDLE, DWORD, DWORD, HANDLE);
static WaitServiceStateFn load_wait_service_state(void) {
    HANDLE sechost = LoadLibraryA("sechost.dll");
    WaitServiceStateFn wait = sechost ? (WaitServiceStateFn)GetProcAddress(sechost, "WaitServiceState") : 0;
    if (!wait) fail("WaitServiceState unavailable", GetLastError());
    return wait;
}

static WORD own_name[] = L"NtemuTestService";
static WORD shared_name[] = L"NtemuSharedService";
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

static void check_stopped(HANDLE service) {
    ProcessStatus info;
    DWORD need;
    CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&info, sizeof(info), &need));
    if (info.status.state != STOPPED) fail("expected stopped service", info.status.state);
    if (info.pid) fail("stopped service PID", info.pid);
}

static void expect_start_error(HANDLE service, DWORD expected, const char* what) {
    if (StartServiceW(service, 0, 0)) fail(what, 0);
    DWORD error = GetLastError();
    if (error != expected) fail(what, error);
    check_stopped(service);
}

// Use only our two demand-start fixtures. Never edit system services or their dependencies.
static void dependencies(HANDLE scm) {
    DWORD same = ~0u;
    WORD image[] = L"C:\\service_pe.exe";
    HANDLE base = CreateServiceW(scm, own_name, 0, 0x10037, 0x10, 4, 1, image, 0, 0, 0, 0, 0);
    CHECK(base);
    HANDLE dependent = CreateServiceW(scm, shared_name, 0, 0x10037, 0x20, 3, 1, image,
                                      0, 0, L"NtemuTestService\0", 0, 0);
    CHECK(dependent);
    expect_start_error(base, 1058, "disabled");
    expect_start_error(dependent, 1068, "disabled dependency");
    CHECK(ChangeServiceConfigW(dependent, same, same, same, 0, 0, 0, L"NtemuMissingDependency\0", 0, 0, 0));
    expect_start_error(dependent, 1075, "missing dependency");
    CHECK(ChangeServiceConfigW(dependent, same, same, same, image, 0, 0, L"NtemuTestService\0", 0, 0, 0));
    CHECK(ChangeServiceConfigW(base, same, 3, same, 0, 0, 0, 0, 0, 0, 0));
    if (ChangeServiceConfigW(base, same, same, same, 0, 0, 0, L"NtemuSharedService\0", 0, 0, 0) ||
        GetLastError() != 1059) fail("circular dependency", GetLastError());

    // Start through the repaired edge. Both dispatchers must be running in distinct processes.
    prepare_logon_result();
    CHECK(StartServiceW(dependent, 0, 0));
    DWORD pid = await_state(dependent, RUNNING, 0x20);
    DWORD parent = await_state(base, RUNNING, 0x10);
    if (pid == parent) fail("dependency shares PID", pid);
    check_sessions(pid);
    check_sessions(parent);
    check_console_logon(parent);
    Status status;
    if (ControlService(base, 1, &status) || GetLastError() != 1051)
        fail("stop with a running dependent", GetLastError());
    CHECK(ControlService(dependent, 1, &status));
    await_state(dependent, STOPPED, 0x20);
    CHECK(ControlService(base, 1, &status));
    await_state(base, STOPPED, 0x10);
    CHECK(ChangeServiceConfigW(dependent, same, same, same,
          L"%SystemRoot%\\System32\\svchost.exe -k NtemuMissingGroup", 0, 0, L"\0", 0, 0, 0));
    // svchost exits before registering a dispatcher for a missing group.
    expect_start_error(dependent, 1053, "invalid svchost group");
    CHECK(DeleteService(dependent));
    CHECK(DeleteService(base));
    CHECK(CloseServiceHandle(dependent));
    CHECK(CloseServiceHandle(base));
    CHECK(CloseServiceHandle(scm));
    test_out("dependencies ok\n");
    ExitProcess(0);
}

void mainCRTStartup(void) {
    char* cmd = GetCommandLineA();
    char mode = cmd[test_strlen(cmd) - 1]; // Single-letter argument; basic invocation ends in .exe or quote.
    WORD* name = mode == 'S' ? shared_name : own_name;
    DWORD type = mode == 'S' ? 0x20 : 0x10;
    HANDLE scm = OpenSCManagerW(0, 0, 3); // CONNECT | CREATE_SERVICE
    if (!scm) fail("OpenSCManagerW", GetLastError());
    // These scenarios assert the exact display name and change the service
    // database. Windows can still return the key name during autostart.
    // Leave early client access to the cold-start lifecycle tests.
    if (mode != 'A' && mode != 'B') {
        HANDLE complete = OpenEventA(0x100000, 0, "Global\\SC_AutoStartComplete");
        CHECK(complete);
        CHECK(WaitForSingleObject(complete, 10000) == WAIT_OBJECT_0);
        CHECK(CloseHandle(complete));
    }
    if (mode == 'D') dependencies(scm);
    if (mode == 'C') {
        HANDLE cold = OpenServiceW(scm, name, 0x10005);
        CHECK(cold);
        check_display(cold, changed);
        check_stopped(cold);
        CHECK(DeleteService(cold));
        CHECK(CloseServiceHandle(cold));
        CHECK(CloseServiceHandle(scm));
        test_out("cold ok\n");
        ExitProcess(0);
    }
    if (mode == 'X') {
        if (OpenServiceW(scm, name, 4) || GetLastError() != 1060) fail("cold deletion", GetLastError());
        CHECK(CloseServiceHandle(scm));
        test_out("deleted ok\n");
        ExitProcess(0);
    }
    if (mode == 'A') {
        HANDLE held = OpenServiceW(scm, name, 5);
        CHECK(held);
        DWORD pid = await_state(held, RUNNING, 0x10);
        print_number(pid);
        test_out("\n");
        gate("C:\\renamed");
        check_display(held, changed);
        if (await_state(held, RUNNING, 0x10) != pid) fail("service PID changed", pid);
        CHECK(CloseServiceHandle(held));
        CHECK(CloseServiceHandle(scm));
        ExitProcess(0);
    }
    if (mode == 'B') {
        HANDLE peer = OpenServiceW(scm, name, 7);
        CHECK(peer);
        check_display(peer, display);
        print_number(await_state(peer, RUNNING, 0x10));
        test_out("\n");
        rename_service(peer, changed);
        CHECK(CloseServiceHandle(peer));
        CHECK(CloseServiceHandle(scm));
        ExitProcess(0);
    }
    // DELETE | START | STOP | QUERY_STATUS | CHANGE_CONFIG | QUERY_CONFIG
    HANDLE service = CreateServiceW(scm, name, L"Ntemu test service", 0x10037, type, 3, 1,
                                    L"C:\\service_pe.exe", 0, 0, 0, L"LocalSystem", 0);
    if (!service) fail("CreateServiceW", GetLastError());
    rename_service(service, display);
    check_display(service, display);

    if (type == 0x10) prepare_logon_result();
    CHECK(StartServiceW(service, 0, 0));
    WaitServiceStateFn wait_state = load_wait_service_state();
    if (!wait_state(service, 8 /* SERVICE_RUNNING mask */, 5000, 0)) {
        DWORD error = GetLastError(), need;
        ProcessStatus info;
        if (QueryServiceStatusEx(service, 0, (BYTE*)&info, sizeof(info), &need)) {
            test_out("service_client: last state=");
            print_number(info.status.state);
            test_out(" exit=");
            print_number(info.status.exit);
            test_out(" specific=");
            print_number(info.status.specific);
            test_out("\n");
        }
        fail("WaitServiceState RUNNING", error);
    }
    DWORD service_pid = await_state(service, RUNNING, type);
    check_sessions(service_pid);
    if (type == 0x10) check_console_logon(service_pid);
    check_events(mode == 'S');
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
    await_state(observer, STOPPED, type);
    if (!wait_state(service, 1 /* SERVICE_STOPPED mask */, 0, 0))
        fail("WaitServiceState STOPPED after stop", GetLastError());
    if (wait_state(service, 8 /* SERVICE_RUNNING mask */, 0, 0) || GetLastError() != 1460)
        fail("WaitServiceState RUNNING after stop should time out", GetLastError());
    CHECK(DeleteService(service));
    CHECK(CloseServiceHandle(service));
    // Win11 still permits query handles while deletion is pending. The
    // service name must stay reserved until the last handle closes.
    if (CreateServiceW(scm, name, display, 4, type, 3, 1, L"C:\\service_pe.exe", 0, 0, 0, L"LocalSystem", 0) ||
        GetLastError() != 1072) fail("not marked for deletion", GetLastError());
    CHECK(CloseServiceHandle(observer));
    for (unsigned i = 0; ; ++i) {
        HANDLE found = OpenServiceW(scm, name, 4);
        if (found) {
            CHECK(CloseServiceHandle(found));
            if (i == 100) fail("deleted service still opens", 0);
        } else {
            DWORD error = GetLastError();
            if (error == 1060) break; // ERROR_SERVICE_DOES_NOT_EXIST
            if (error != 1072 || i == 100) fail("OpenServiceW after deletion", error);
        }
        Sleep(25); // Dispatcher may still be exiting while marked for deletion.
    }
    CHECK(CloseServiceHandle(scm));
    test_out(mode == 'S' ? "service_pe shared ok\n" : "service_pe ok\n");
    ExitProcess(0);
}
