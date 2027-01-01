#include "win.h"
#define API __declspec(dllimport)

typedef struct { WORD *name; void (__stdcall *main)(DWORD, WORD**); } Entry;
typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint; } Status;
typedef DWORD (__stdcall *Handler)(DWORD, DWORD, void*, void*);
API DWORD GetLastError(void);
API DWORD GetCurrentProcessId(void);
API BOOL ProcessIdToSessionId(DWORD, DWORD*);
API DWORD WTSGetActiveConsoleSessionId(void);
API BOOL OpenProcessToken(HANDLE, DWORD, HANDLE*);
API BOOL GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);
API HANDLE LoadLibraryA(const char*);
API DWORD GetLengthSid(void*);
API void SetLastError(DWORD);
ULONG_PTR __readgsqword(DWORD);
#pragma intrinsic(__readgsqword)
API BOOL StartServiceCtrlDispatcherW(Entry*);
API HANDLE RegisterServiceCtrlHandlerExW(WORD*, Handler, void*);
API BOOL SetServiceStatus(HANDLE, Status*);

enum { STOPPED = 1, START_PENDING, STOP_PENDING, RUNNING };
enum { CONTROL_STOP = 1, CONTROL_INTERROGATE = 4, CONTROL_SHUTDOWN = 5 };
enum { ACCEPT_STOP = 1, ACCEPT_SHUTDOWN = 4 };
enum { SERVICE_WIN32_OWN_PROCESS = 0x10, SERVICE_WIN32_SHARE_PROCESS = 0x20 };
static WORD name[] = L"NtemuTestService";
static WORD shared_name[] = L"NtemuSharedService";
static HANDLE registration;
static WORD *service_name = name;
static DWORD service_type = SERVICE_WIN32_OWN_PROCESS;

// Detached services have no console. Preserve the first failure, including a
// child failure that otherwise reaches the client only as a dispatcher exit.
static __declspec(noreturn) void fail(const char* message, DWORD code) {
    HANDLE file = CreateFileA("C:\\service.failure", 0x40000000, 0, 0, 1, 0, 0);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written;
        char hex[] = "code=0x00000000\n";
        for (unsigned i = 0; i < 8; ++i) hex[14-i] = "0123456789abcdef"[(code >> (4*i)) & 15];
        WriteFile(file, message, test_strlen(message), &written, 0);
        WriteFile(file, hex, sizeof(hex) - 1, &written, 0);
        CloseHandle(file);
    }
    ExitProcess(code ? code : 1);
}

static void report(DWORD state, DWORD error, const char* failure) {
    DWORD pending = state == START_PENDING || state == STOP_PENDING;
    DWORD controls = state == RUNNING ? ACCEPT_STOP | ACCEPT_SHUTDOWN : 0;
    Status status = {service_type, state, controls, error, 0, pending, pending ? 5000 : 0};
    if (!SetServiceStatus(registration, &status)) fail(failure, GetLastError());
}

static DWORD __stdcall control(DWORD code, DWORD type, void* data, void* event) {
    (void)type;
    (void)data;
    if (code == CONTROL_INTERROGATE) return 0;
    if (code != CONTROL_STOP && code != CONTROL_SHUTDOWN) return 120; // ERROR_CALL_NOT_IMPLEMENTED
    report(STOP_PENDING, 0, "service_pe: STOP_PENDING failed\n");
    BOOL stuck = GetFileAttributesA("C:\\stuck") != 0xffffffff;
    const char* path = code == CONTROL_SHUTDOWN ? "C:\\shutdown.marker" : "C:\\stop.marker";
    HANDLE marker = CreateFileA(path, 0x40000000, 0, 0, 2, 0, 0);
    DWORD written;
    if (marker == INVALID_HANDLE_VALUE || !WriteFile(marker, stuck ? "stuck" : "grace", 5, &written, 0) ||
        written != 5 || !CloseHandle(marker)) fail("service_pe: control marker failed\n", GetLastError());
    if (stuck) return 0; // Leave service_main blocked in STOP_PENDING until forced teardown.
    if (!SetEvent(event)) return GetLastError();
    return 0;
}

static void check_session(void) {
    BYTE* peb = (BYTE*)__readgsqword(0x60);
    DWORD peb_session = *(DWORD*)(peb + 0x2c0);
    if (peb_session) fail("service_pe: PEB session not zero\n", peb_session);
    typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);
    Query query = (Query)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    DWORD session = ~0u, size;
    if (!query) fail("service_pe: missing NtQueryInformationProcess\n", GetLastError());
    DWORD status = query(GetCurrentProcess(), 24, &session, sizeof(session), 0);
    if (status) fail("service_pe: ProcessSessionInformation failed\n", status);
    if (session) fail("service_pe: ProcessSessionInformation not zero\n", session);
    session = ~0u;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) fail("service_pe: ProcessIdToSessionId\n", GetLastError());
    if (session) fail("service_pe: current process session not zero\n", session);
    DWORD active = WTSGetActiveConsoleSessionId();
    if (active != 1) fail("service_pe: active console not one\n", active);
    static const WORD expected[] = L"C:\\Windows\\System32\\config\\systemprofile";
    WORD profile[128];
    if (GetEnvironmentVariableW(L"USERPROFILE", profile, 128) != sizeof(expected) / sizeof(WORD) - 1)
        fail("service_pe: missing profile\n", GetLastError());
    for (DWORD i = 0; i < sizeof(expected) / sizeof(WORD); ++i)
        if (profile[i] != expected[i]) fail("service_pe: wrong profile at index\n", i);
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), 8, &token)) fail("service_pe: TOKEN_QUERY failed\n", GetLastError());
    session = ~0u;
    if (!GetTokenInformation(token, 12 /* TokenSessionId */, &session, sizeof(session), &size))
        fail("service_pe: TokenSessionId failed\n", GetLastError());
    if (size != sizeof(session)) fail("service_pe: TokenSessionId size\n", size);
    if (session) fail("service_pe: token session not zero\n", session);
    struct { BYTE* sid; DWORD attributes; BYTE storage[64]; } user;
    static const BYTE system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    if (!GetTokenInformation(token, 1 /* TokenUser */, &user, sizeof(user), &size))
        fail("service_pe: TokenUser failed\n", GetLastError());
    for (DWORD i = 0; i < sizeof(system); ++i)
        if (user.sid[i] != system[i]) fail("service_pe: not LocalSystem at SID byte\n", i);
    struct { DWORD count; ULONG_PTR data[64]; } groups;
    if (!GetTokenInformation(token, 28 /* TokenLogonSid */, &groups, sizeof(groups), &size))
        fail("service_pe: TokenLogonSid failed\n", GetLastError());
    if (groups.count) fail("service_pe: unexpected interactive logon SID\n", groups.count);
    if (!CloseHandle(token)) fail("service_pe: close token failed\n", GetLastError());
}

static void check_console_token(void) {
    typedef BOOL (__stdcall *QueryUserToken)(DWORD, HANDLE*);
    typedef DWORD (__stdcall *QueryObject)(HANDLE, DWORD, void*, DWORD, DWORD*);
    HANDLE dll = LoadLibraryA("WTSAPI32.DLL");
    if (!dll) fail("service_pe: load WTSAPI32.DLL\n", GetLastError());
    QueryUserToken query = (QueryUserToken)GetProcAddress(dll, "WTSQueryUserToken");
    if (!query) fail("service_pe: missing WTSQueryUserToken\n", GetLastError());
    QueryObject object = (QueryObject)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    if (!object) fail("service_pe: missing NtQueryObject\n", GetLastError());

    DWORD active = WTSGetActiveConsoleSessionId(), size;
    HANDLE token = 0;
    if (!query(active, &token) || !token || token == INVALID_HANDLE_VALUE)
        fail("service_pe: WTSQueryUserToken(active)\n", GetLastError());
    DWORD basic[14];
    DWORD status = object(token, 0 /* ObjectBasicInformation */, basic, sizeof(basic), &size);
    if (status) fail("service_pe: WTS NtQueryObject\n", status);
    // CreateProcessAsUser requires TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY.
    const DWORD required = 1 | 2 | 8;
    if ((basic[1] & required) != required) fail("service_pe: WTS GrantedAccess\n", basic[1]);
    DWORD type = 0, session = ~0u;
    if (!GetTokenInformation(token, 8 /* TokenType */, &type, sizeof(type), &size))
        fail("service_pe: WTS TokenType\n", GetLastError());
    if (size != sizeof(type) || type != 1 /* TokenPrimary */) fail("service_pe: not primary\n", type);
    if (!GetTokenInformation(token, 12 /* TokenSessionId */, &session, sizeof(session), &size))
        fail("service_pe: WTS TokenSessionId\n", GetLastError());
    if (size != sizeof(session) || session != active) fail("service_pe: wrong WTS session\n", session);

    struct { BYTE* sid; DWORD attributes; BYTE storage[72]; } user;
    ULONG_PTR stats[7];
    if (!GetTokenInformation(token, 1 /* TokenUser */, &user, sizeof(user), &size))
        fail("service_pe: WTS TokenUser\n", GetLastError());
    if (!GetTokenInformation(token, 10 /* TokenStatistics */, stats, sizeof(stats), &size))
        fail("service_pe: WTS TokenStatistics\n", GetLastError());
    if (size != sizeof(stats) || !stats[1]) fail("service_pe: missing WTS logon ID\n", size);
    if (!CloseHandle(token)) fail("service_pe: close WTS token\n", GetLastError());
    SetLastError(0);
    if (GetTokenInformation(token, 8, &type, sizeof(type), &size) || GetLastError() != 6)
        fail("service_pe: expected ERROR_INVALID_HANDLE after close\n", GetLastError());
    token = 0;
    SetLastError(0);
    if (query(0x12345678, &token) || token || !GetLastError())
        fail("service_pe: invalid WTS session\n", GetLastError());

    // Publish only values, never guest pointers or token handles, before SERVICE_RUNNING.
    struct { ULONG_PTR auth_id; DWORD pid; BYTE sid[68]; } logon;
    test_zero(&logon, sizeof(logon));
    logon.auth_id = stats[1]; // TOKEN_STATISTICS: TokenId followed by the logon LUID.
    logon.pid = GetCurrentProcessId();
    DWORD length = GetLengthSid(user.sid);
    if (length < 8 || length > sizeof(logon.sid)) fail("service_pe: WTS SID length\n", length);
    for (DWORD i = 0; i < length; ++i) logon.sid[i] = user.sid[i];
    HANDLE file = CreateFileA("C:\\service.logon", 0x40000000, 0, 0, 3, 0, 0);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, &logon, sizeof(logon), &size, 0) ||
        size != sizeof(logon) || !CloseHandle(file)) fail("service_pe: write WTS logon\n", GetLastError());
}

static void __stdcall service_main(DWORD argc, WORD** argv) {
    (void)argc;
    (void)argv;
    HANDLE event = CreateEventA(0, 1, 0, 0);
    if (!event) fail("service_pe: CreateEvent failed\n", GetLastError());
    registration = RegisterServiceCtrlHandlerExW(service_name, control, event);
    if (!registration) fail("service_pe: RegisterServiceCtrlHandlerExW failed\n", GetLastError());
    report(START_PENDING, 0, "service_pe: START_PENDING failed\n");
    check_session();
    if (service_type == SERVICE_WIN32_OWN_PROCESS) check_console_token();
    // A service child is not an SCM launch. It inherits both the primary
    // token and this environment change, rather than a fresh service block.
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    char path[512], cmd[] = "C:\\service_pe.exe child";
    DWORD code;
    if (!GetModuleFileNameA(0, path, sizeof(path))) fail("service_pe: GetModuleFileNameA\n", GetLastError());
    if (!SetEnvironmentVariableW(L"NTEMU_PE_CHILD", L"1")) fail("service_pe: set child marker\n", GetLastError());
    if (!CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) fail("service_pe: CreateProcessA\n", GetLastError());
    DWORD wait = WaitForSingleObject(pi.hProcess, 3000);
    if (wait) fail("service_pe: child wait\n", wait == 0xffffffff ? GetLastError() : wait);
    if (!GetExitCodeProcess(pi.hProcess, &code)) fail("service_pe: GetExitCodeProcess\n", GetLastError());
    if (code != 42) fail("service_pe: child identity or environment\n", code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    // Publish both events before RUNNING and keep them alive through the client's probes.
    // Explicitly share only SYNCHRONIZE with interactive clients.
    DWORD sd[] = {0x80040001, 0, 0, 0, 20, 0x001c0002, 1,
                  0x00140000, 0x100000, 0x101, 0x01000000, 0};
    struct { DWORD length; void* sd; BOOL inherit; } sa = {sizeof(sa), sd, 0};
    // Dependency recovery runs both PEs concurrently. Each needs its own event DACL.
    BOOL shared = service_type == SERVICE_WIN32_SHARE_PROCESS;
    HANDLE global = CreateEventA(&sa, 1, 1, shared ? "Global\\NtemuSharedPE" : "Global\\NtemuServiceShared");
    if (!global) fail("service_pe: create Global event\n", GetLastError());
    HANDLE local = CreateEventA(0, 1, 1, shared ? "Local\\NtemuSharedPEPrivate" : "Local\\NtemuServicePrivate");
    if (!local) fail("service_pe: create Local event\n", GetLastError());
    report(RUNNING, 0, "service_pe: RUNNING failed\n");
    DWORD result = WaitForSingleObject(event, 60000);
    DWORD error = result == 0xffffffff ? GetLastError() : result;
    CloseHandle(local);
    CloseHandle(global);
    CloseHandle(event);
    if (error) test_out("service_pe: stop event wait failed or timed out\n");
    report(STOPPED, error, "service_pe: STOPPED failed\n");
}
static void __stdcall shared_main(DWORD argc, WORD** argv) {
    service_name = shared_name;
    service_type = SERVICE_WIN32_SHARE_PROCESS;
    service_main(argc, argv);
}
void mainCRTStartup(void) {
    WORD marker[2];
    if (GetEnvironmentVariableW(L"NTEMU_PE_CHILD", marker, 2) == 1) {
        check_session();
        ExitProcess(42);
    }
    static Entry table[] = {{name, service_main}, {shared_name, shared_main}, {0, 0}};
    if (!StartServiceCtrlDispatcherW(table))
        fail("service_pe: StartServiceCtrlDispatcherW failed\n", GetLastError());
    ExitProcess(0);
}
