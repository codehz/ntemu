// Winlogon system notifications. The subscriber registers a dynamic local
// endpoint and uses its lower-case component name as the RPC object UUID.
#include <windows.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <userenv.h>

static HANDLE profile;

DWORD unload_profile(HANDLE user) {
    if (!profile) return ERROR_SUCCESS;
    HANDLE key = profile;
    profile = NULL;
    return UnloadUserProfile(user, key) ? ERROR_SUCCESS : GetLastError();
}

DWORD load_profile(HANDLE user, const WCHAR* name) {
    // Phase 1 alone does not guarantee that the userenv endpoint is ready.
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) return GetLastError();
    SC_HANDLE service = OpenServiceW(manager, L"ProfSvc", SERVICE_QUERY_STATUS | SERVICE_START);
    DWORD error = service ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(manager);
    if (!service) return error;
    SERVICE_STATUS state;
    if (!StartServiceW(service, 0, NULL)) {
        error = GetLastError();
        if (error == ERROR_SERVICE_ALREADY_RUNNING) error = ERROR_SUCCESS;
    }
    while (!error) {
        if (!QueryServiceStatus(service, &state)) { error = GetLastError(); break; }
        if (state.dwCurrentState == SERVICE_RUNNING) break;
        if (state.dwCurrentState != SERVICE_START_PENDING) {
            error = state.dwWin32ExitCode ? state.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE;
            break;
        }
        Sleep(25);
    }
    CloseServiceHandle(service);
    if (error) return error;
    PROFILEINFOW info = {.dwSize = sizeof(info), .dwFlags = 1 /* PI_NOUI */, .lpUserName = (WCHAR*)name};
    if (!LoadUserProfileW(user, &info)) return GetLastError();
    profile = info.hProfile;
    return ERROR_SUCCESS;
}

static RPC_CLIENT_INTERFACE subscriber = {
    sizeof(RPC_CLIENT_INTERFACE),
    {{0xc9ac6db5, 0x82b7, 0x4e55, {0xae,0x8a,0xe4,0x64,0xed,0x7b,0x42,0x77}}, {1,0}},
    {{0x8a885d04, 0x1ceb, 0x11c9, {0x9f,0xe8,8,0,0x2b,0x10,0x48,0x60}}, {2,0}}
};

static DWORD notify(RPC_BINDING_HANDLE binding, DWORD method, DWORD session) {
    // NDR32. The 128-WCHAR status string is output-only. The embedded
    // logon client has no profile-specific environment overrides.
    const DWORD count = 2; // empty, double-NUL-terminated environment
    RPC_MESSAGE message = {0};
    message.Handle = binding;
    message.DataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
    message.RpcInterfaceInformation = &subscriber;
    message.ProcNum = method;
    message.BufferLength = method == 4 ? 24 : 8;
    DWORD error = I_RpcGetBuffer(&message);
    if (error) return error;
    DWORD* p = message.Buffer;
    *p++ = session;
    *p++ = 0x10; // workstation
    if (method == 4) {
        *p++ = LOGON32_LOGON_INTERACTIVE;
        *p++ = count;
        *p++ = count;
        *p = 0;
    }
    error = I_RpcSendReceive(&message);
    if (error) return error;
    p = message.Buffer;
    error = RPC_X_BAD_STUB_DATA;
    if (message.BufferLength >= 16 && !p[0] && p[1] && p[1] <= 128) {
        DWORD end = 2 + (p[1] + 1) / 2;
        if (message.BufferLength >= (end + 1) * sizeof(DWORD) && !((WCHAR*)(p + 2))[p[1] - 1])
            error = p[end];
    }
    I_RpcFreeBuffer(&message);
    return error;
}

void init_appearance(void);

// UXInit can load styles locally even without a running Themes service.
// Only an explicit SCM disable opts the console out of visual styles.
static BOOL themes_disabled(void) {
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) return FALSE;
    SC_HANDLE service = OpenServiceW(manager, L"Themes", SERVICE_QUERY_CONFIG);
    CloseServiceHandle(manager);
    if (!service) return FALSE;

    DWORD size = 0;
    BOOL disabled = FALSE;
    QueryServiceConfigW(service, NULL, 0, &size);
    if (size) {
        QUERY_SERVICE_CONFIGW* config = LocalAlloc(LMEM_FIXED, size);
        if (config) {
            disabled = QueryServiceConfigW(service, config, size, &size) && config->dwStartType == SERVICE_DISABLED;
            LocalFree(config);
        }
    }
    CloseServiceHandle(service);
    return disabled;
}

// UXInit owns the console's ThemeSection and watches ThemesStartEvent for
// the lifetime of the login process. The create callbacks run as SYSTEM.
static HMODULE create_themes(void) {
    if (themes_disabled()) return NULL;
    HMODULE module = LoadLibraryExW(L"UXInit.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) return NULL;
    typedef void (WINAPI *Create)(void);
    Create early = (Create)GetProcAddress(module, "ThemesOnEarlyCreateSession");
    Create create = (Create)GetProcAddress(module, "ThemesOnCreateSession");
    if (!early || !create) return NULL;
    early();
    create();
    return module;
}

DWORD notify_session(HANDLE user) {
    static const char object[16] = "termsrv";
    DWORD session;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return GetLastError();
    RPC_BINDING_HANDLE binding;
    DWORD error = RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:", &binding);
    if (error) return error;
    error = RpcBindingSetObject(binding, (UUID*)object);
    if (!error) error = RpcEpResolveBinding(binding, &subscriber);
    if (!error) error = notify(binding, 1, session);
    HMODULE themes = error ? NULL : create_themes();
    if (!error) {
        if (!ImpersonateLoggedOnUser(user)) error = GetLastError();
        else {
            error = notify(binding, 4, session);
            if (!error && themes) {
                typedef void (WINAPI *Logon)(DWORD);
                Logon logon = (Logon)GetProcAddress(themes, "ThemesOnLogon");
                if (logon) logon(0);
                init_appearance();
            }
            if (!RevertToSelf()) ExitProcess(1);
        }
    }
    RpcBindingFree(&binding);
    return error;
}
