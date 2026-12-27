#include "win.h"

__declspec(dllimport) HANDLE __stdcall LoadLibraryA(LPCSTR);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);

#define SC_MANAGER_CONNECT 1
#define SC_MANAGER_ENUMERATE_SERVICE 4
#define SERVICE_QUERY_STATUS 4
#define SC_STATUS_PROCESS_INFO 0

typedef struct {
    DWORD type, state, controls, win32_exit, service_exit, checkpoint, hint, pid, flags;
} Status;

static HANDLE (__stdcall *OpenSCManagerW)(const WORD*, const WORD*, DWORD);
static HANDLE (__stdcall *OpenServiceW)(HANDLE, const WORD*, DWORD);
static BOOL (__stdcall *QueryServiceStatusEx)(HANDLE, DWORD, BYTE*, DWORD, DWORD*);
static BOOL (__stdcall *CloseServiceHandle)(HANDLE);

static char line[512];
static char* end = line;

static void text(const char* s) {
    while (*s) *end++ = *s++;
}

static void number(DWORD n) {
    char digits[10];
    unsigned i = 0;
    do {
        digits[i++] = '0' + n % 10;
        n /= 10;
    } while (n);
    while (i) *end++ = digits[--i];
}

static void result(BOOL ok) {
    if (ok) {
        text("ok");
    } else {
        DWORD error = GetLastError();
        text("err:");
        number(error);
    }
}

static BOOL query(HANDLE service, Status* status, DWORD size) {
    DWORD needed = ~0u;
    BOOL ok = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE*)status, size, &needed);
    result(ok);
    text(" needed=");
    if (needed == ~0u) text("unchanged");
    else number(needed);
    return ok;
}

// RpcEpResolveBinding expects RPC_CLIENT_INTERFACE, not a bare UUID.
typedef struct {
    DWORD id;
    WORD b, c;
    BYTE tail[8];
    WORD major, minor;
} Syntax;
typedef struct {
    DWORD size;
    Syntax interface, transfer;
    void* dispatch;
    DWORD count;
    void *endpoints, *reserved, *interpreter;
    DWORD flags;
} Client;
static Client scm_client = {
    sizeof(Client),
    {0x367abb81, 0x9844, 0x35f1, {0xad,0x32,0x98,0xf0,0x38,0,0x10,3}, 2, 0},
    {0x8a885d04, 0x1ceb, 0x11c9, {0x9f,0xe8,8,0,0x2b,0x10,0x48,0x60}, 2, 0}
};

static void endpoint(void) {
    text(" epm:");
    HANDLE rpc = LoadLibraryA("rpcrt4.dll");
    DWORD error;
#define RPC(fn, ...) DWORD (__stdcall *fn)(__VA_ARGS__) = rpc ? GetProcAddress(rpc, #fn) : 0; \
    if (!fn) { error = GetLastError(); goto failed; }
    RPC(RpcStringBindingComposeW, WORD*, WORD*, WORD*, WORD*, WORD*, WORD**);
    RPC(RpcBindingFromStringBindingW, WORD*, HANDLE*);
    RPC(RpcEpResolveBinding, HANDLE, Client*);
    RPC(RpcBindingToStringBindingW, HANDLE, WORD**);
    RPC(RpcBindingFree, HANDLE*);
    RPC(RpcStringFreeW, WORD**);
#undef RPC
    WORD *input = 0, *output = 0;
    HANDLE binding = 0;
    error = RpcStringBindingComposeW(0, L"ncacn_np", 0, 0, 0, &input);
    if (!error) error = RpcBindingFromStringBindingW(input, &binding);
    if (!error) error = RpcEpResolveBinding(binding, &scm_client);
    if (!error) error = RpcBindingToStringBindingW(binding, &output);
    if (!error) {
        for (WORD* p = output; *p && end < line + sizeof(line) - 2; ++p) *end++ = (char)*p;
    }
    if (output) RpcStringFreeW(&output);
    if (binding) RpcBindingFree(&binding);
    if (input) RpcStringFreeW(&input);
    if (!error) return;
failed:
    text("err:");
    number(error);
}

static void observe(const char* role) {
    text(role);
    text(" pid=");
    number(GetCurrentProcessId());
    HANDLE dll = LoadLibraryA("advapi32.dll");
#define LOAD(fn) ((fn = GetProcAddress(dll, #fn)) != 0)
    HANDLE scm = 0, service = 0;
    if (!dll || !LOAD(OpenSCManagerW) || !LOAD(OpenServiceW) ||
        !LOAD(QueryServiceStatusEx) || !LOAD(CloseServiceHandle)) {
        text(" advapi32=");
        result(0);
        text(" scm=-");
    } else {
        text(" scm=");
        scm = OpenSCManagerW(0, 0, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        result(scm != 0);
    }
    text(" service=");
    if (scm) {
        service = OpenServiceW(scm, L"WinHttpAutoProxySvc", SERVICE_QUERY_STATUS);
        result(service != 0);
    } else text("-");

    Status status;
    BOOL valid = 0;
    if (service) {
        test_zero(&status, sizeof(status));
        text(" short=");
        query(service, &status, 1);
        test_zero(&status, sizeof(status));
        text(" full=");
        valid = query(service, &status, sizeof(status));
        CloseServiceHandle(service);
    } else text(" short=- needed=- full=- needed=-");
    if (scm) CloseServiceHandle(scm);
    if (valid) {
        text(" type=");
        number(status.type);
        text(" state=");
        number(status.state);
        text(" service_pid=");
        number(status.pid);
    } else text(" type=- state=- service_pid=-");
    endpoint();
    text("\n");
    test_out(line);
}

void mainCRTStartup(void) {
    WORD role[2];
    if (GetEnvironmentVariableW(L"NTEMU_SCM_ROLE", role, 2) == 1) {
        observe(role[0] == '1' ? "child1" : "child2");
        ExitProcess(0);
    }

    struct STARTUPINFOA si;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    char app[600], cmd[600];
    DWORD length = GetModuleFileNameA(0, app, sizeof(app));
    HANDLE children[2] = {0, 0};
    DWORD failed = 0;
    for (unsigned i = 0; i < 2; ++i) {
        struct PROCESS_INFORMATION pi;
        if (!length || length >= sizeof(app) ||
            !SetEnvironmentVariableW(L"NTEMU_SCM_ROLE", i ? L"2" : L"1")) {
            failed = 1;
            continue;
        }
        test_copy(cmd, app);
        if (!CreateProcessA(app, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) {
            failed = 1;
            continue;
        }
        children[i] = pi.hProcess;
        CloseHandle(pi.hThread);
    }
    for (unsigned i = 0; i < 2; ++i) {
        HANDLE child = children[i];
        if (!child) continue;
        DWORD code;
        if (WaitForSingleObject(child, 20000) != WAIT_OBJECT_0 ||
            !GetExitCodeProcess(child, &code) || code) failed = 1;
        CloseHandle(child);
    }
    observe("parent");
    ExitProcess(failed);
}
