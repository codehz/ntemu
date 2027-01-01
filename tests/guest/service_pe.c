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
ULONG_PTR __readgsqword(DWORD);
#pragma intrinsic(__readgsqword)
API BOOL StartServiceCtrlDispatcherW(Entry*);
API HANDLE RegisterServiceCtrlHandlerExW(WORD*, Handler, void*);
API BOOL SetServiceStatus(HANDLE, Status*);

enum { STOPPED = 1, START_PENDING, STOP_PENDING, RUNNING };
enum { SERVICE_WIN32_OWN_PROCESS = 0x10, SERVICE_WIN32_SHARE_PROCESS = 0x20 };
static WORD name[] = L"NtemuTestService";
static WORD shared_name[] = L"NtemuSharedService";
static HANDLE registration;
static WORD *service_name = name;
static DWORD service_type = SERVICE_WIN32_OWN_PROCESS;

static void report(DWORD state, DWORD error, const char* failure) {
    DWORD pending = state == START_PENDING || state == STOP_PENDING;
    Status status = {service_type, state, state == RUNNING, error, 0, pending, pending ? 5000 : 0};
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

static void check_session(void) {
    BYTE* peb = (BYTE*)__readgsqword(0x60);
    if (*(DWORD*)(peb + 0x2c0) != 0) test_fail("service_pe: PEB session not zero\n", 1);
    typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);
    Query query = (Query)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    DWORD session = ~0u, size;
    if (!query || query(GetCurrentProcess(), 24, &session, sizeof(session), 0) || session)
        test_fail("service_pe: ProcessSessionInformation failed\n", 1);
    session = ~0u;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || session != 0)
        test_fail("service_pe: current process session not zero\n", 1);
    if (WTSGetActiveConsoleSessionId() != 1) test_fail("service_pe: active console not one\n", 1);
    static const WORD expected[] = L"C:\\Windows\\System32\\config\\systemprofile";
    WORD profile[128];
    if (GetEnvironmentVariableW(L"USERPROFILE", profile, 128) != sizeof(expected) / sizeof(WORD) - 1)
        test_fail("service_pe: missing profile\n", 1);
    for (DWORD i = 0; i < sizeof(expected) / sizeof(WORD); ++i)
        if (profile[i] != expected[i]) test_fail("service_pe: wrong profile\n", 1);
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), 8, &token)) test_fail("service_pe: TOKEN_QUERY failed\n", 1);
    session = ~0u;
    if (!GetTokenInformation(token, 12 /* TokenSessionId */, &session, sizeof(session), &size) ||
        size != sizeof(session) || session != 0) test_fail("service_pe: token session not zero\n", 1);
    struct { BYTE* sid; DWORD attributes; BYTE storage[64]; } user;
    static const BYTE system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    if (!GetTokenInformation(token, 1 /* TokenUser */, &user, sizeof(user), &size))
        test_fail("service_pe: TokenUser failed\n", 1);
    for (DWORD i = 0; i < sizeof(system); ++i)
        if (user.sid[i] != system[i]) test_fail("service_pe: not LocalSystem\n", 1);
    struct { DWORD count; ULONG_PTR data[64]; } groups;
    if (!GetTokenInformation(token, 28 /* TokenLogonSid */, &groups, sizeof(groups), &size) || groups.count)
        test_fail("service_pe: unexpected interactive logon SID\n", 1);
    if (!CloseHandle(token)) test_fail("service_pe: close token failed\n", 1);
}

static void __stdcall service_main(DWORD argc, WORD** argv) {
    (void)argc;
    (void)argv;
    HANDLE event = CreateEventA(0, 1, 0, 0);
    if (!event) test_fail("service_pe: CreateEvent failed\n", GetLastError());
    registration = RegisterServiceCtrlHandlerExW(service_name, control, event);
    if (!registration) test_fail("service_pe: RegisterServiceCtrlHandlerExW failed\n", GetLastError());
    report(START_PENDING, 0, "service_pe: START_PENDING failed\n");
    check_session();
    // A service child is not an SCM launch. It inherits both the primary
    // token and this environment change, rather than a fresh service block.
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    char path[512], cmd[] = "service_pe.exe child";
    DWORD code;
    if (!GetModuleFileNameA(0, path, sizeof(path)) || !SetEnvironmentVariableW(L"NTEMU_PE_CHILD", L"1") ||
        !CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi) ||
        WaitForSingleObject(pi.hProcess, 3000) || !GetExitCodeProcess(pi.hProcess, &code) || code != 42)
        test_fail("service_pe: child identity or environment\n", 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    // Publish both events before RUNNING and keep them alive through the client's probes.
    // Explicitly share only SYNCHRONIZE with interactive clients.
    DWORD sd[] = {0x80040001, 0, 0, 0, 20, 0x001c0002, 1,
                  0x00140000, 0x100000, 0x101, 0x01000000, 0};
    struct { DWORD length; void* sd; BOOL inherit; } sa = {sizeof(sa), sd, 0};
    HANDLE global = CreateEventA(&sa, 1, 1, "Global\\NtemuServiceShared");
    HANDLE local = CreateEventA(0, 1, 1, "Local\\NtemuServicePrivate");
    if (!global || !local) test_fail("service_pe: create named events failed\n", 1);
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
        test_fail("service_pe: StartServiceCtrlDispatcherW failed\n", GetLastError());
    ExitProcess(0);
}
