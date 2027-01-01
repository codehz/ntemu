// Exercise stock COM registration and standard marshaling between two processes.
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <winsvc.h>

static const CLSID clsid = {0xd730a683, 0xe8ed, 0x4dce, {0xb3, 0x30, 0x84, 0x74, 0x36, 0x25, 0x01, 0x35}};
static HANDLE ready, stop;
static LONG serial;
static DWORD apartment_thread;
static BOOL service_host;
static DWORD service_logon;

static void out(const char* text) {
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenA(text), &n, NULL);
}
static __declspec(noreturn) void fail(const char* text, DWORD code) {
    char hex[] = " 00000000\n";
    for (int i = 8; i; --i, code >>= 4) hex[i] = "0123456789abcdef"[code & 15];
    if (stop) SetEvent(stop);
    out(text);
    out(hex);
    ExitProcess(1);
}
#define CHECK(x) do { if (!(x)) fail(#x, GetLastError()); } while (0)
#define HR(x) do { HRESULT hr = (x); if (FAILED(hr)) fail(#x, hr); } while (0)

static LONG refs = 1;
static ULONG WINAPI retain(IClassFactory* self) { return InterlockedIncrement(&refs); }
static ULONG WINAPI release(IClassFactory* self) { return InterlockedDecrement(&refs); }
static HRESULT WINAPI query(IClassFactory* self, REFIID iid, void** result) {
    *result = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) return E_NOINTERFACE;
    *result = self;
    retain(self);
    return S_OK;
}
static LUID process_logon(void) {
    HANDLE token;
    DWORD session, size;
    TOKEN_STATISTICS stats;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &size));
    CHECK(session == (service_host ? 0 : 1));
    CHECK(GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &size));
    if (service_host) {
        union { TOKEN_USER user; BYTE storage[128]; } info;
        CHECK(GetTokenInformation(token, TokenUser, &info, sizeof(info), &size));
        WELL_KNOWN_SID_TYPE type = stats.AuthenticationId.LowPart == 0x3e5 ? WinLocalServiceSid :
                                   stats.AuthenticationId.LowPart == 0x3e4 ? WinNetworkServiceSid : WinLocalSystemSid;
        CHECK(IsWellKnownSid(info.user.User.Sid, type));
    }
    CloseHandle(token);
    return stats.AuthenticationId;
}

static HRESULT WINAPI create(IClassFactory* self, IUnknown* outer, REFIID iid, void** result) {
    if (apartment_thread) CHECK(GetCurrentThreadId() == apartment_thread);
    *result = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    IStream* stream;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (FAILED(hr)) return hr;
    LUID logon = process_logon();
    DWORD data[] = {GetCurrentProcessId(), InterlockedIncrement(&serial), logon.LowPart, logon.HighPart};
    LARGE_INTEGER zero = {0};
    hr = IStream_Write(stream, data, sizeof(data), NULL);
    if (SUCCEEDED(hr)) hr = IStream_Seek(stream, zero, STREAM_SEEK_SET, NULL);
    if (SUCCEEDED(hr)) hr = IStream_QueryInterface(stream, iid, result);
    IStream_Release(stream);
    return hr;
}
static HRESULT WINAPI lock(IClassFactory* self, BOOL acquire) {
    if (acquire) retain(self); else release(self);
    return S_OK;
}
static IClassFactoryVtbl methods = {query, retain, release, create, lock};
static IClassFactory factory = {&methods};

#ifdef COM_SURROGATE
HRESULT WINAPI DllGetClassObject(REFCLSID id, REFIID iid, void** result) {
    *result = NULL;
    if (!IsEqualCLSID(id, &clsid)) return CLASS_E_CLASSNOTAVAILABLE;
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (!n || n >= MAX_PATH || lstrcmpiW(path, L"C:\\Windows\\System32\\dllhost.exe")) return E_UNEXPECTED;
    return IClassFactory_QueryInterface(&factory, iid, result);
}

HRESULT WINAPI DllCanUnloadNow(void) {
    return InterlockedCompareExchange(&refs, 1, 1) == 1 ? S_OK : S_FALSE;
}
#else
static void pump(void) {
    for (;;) {
        DWORD result = MsgWaitForMultipleObjectsEx(1, &stop, 10000, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (result == WAIT_OBJECT_0) return;
        CHECK(result == WAIT_OBJECT_0 + 1);
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            CHECK(msg.message != WM_QUIT);
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

static DWORD register_class(void) {
    DWORD cookie;
    HR(CoRegisterClassObject(&clsid, (IUnknown*)&factory, CLSCTX_LOCAL_SERVER,
                             REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &cookie));
    HR(CoResumeClassObjects());
    return cookie;
}

static void serve(void) {
    DWORD cookie = register_class();
    CHECK(SetEvent(ready));
    if (apartment_thread) pump();
    else CHECK(WaitForSingleObject(stop, 10000) == WAIT_OBJECT_0);
    HR(CoRevokeClassObject(cookie));
}

// CopyTo makes a synchronous call back into the waiting client STA. Keep the
// destination non-agile so that a worker thread cannot satisfy the check.
static DWORD copied[4];
static BOOL copying;
static LONG sink_refs = 1;
static ULONG WINAPI sink_add(IStream* self) { return InterlockedIncrement(&sink_refs); }
static ULONG WINAPI sink_release(IStream* self) { return InterlockedDecrement(&sink_refs); }
static HRESULT WINAPI sink_query(IStream* self, REFIID iid, void** result) {
    *result = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_ISequentialStream) &&
        !IsEqualIID(iid, &IID_IStream)) return E_NOINTERFACE;
    *result = self;
    sink_add(self);
    return S_OK;
}
static HRESULT WINAPI sink_write(IStream* self, const void* buf, ULONG size, ULONG* written) {
    CHECK(copying && GetCurrentThreadId() == apartment_thread && size == sizeof(copied));
    CopyMemory(copied, buf, size);
    if (written) *written = size;
    return S_OK;
}
static IStreamVtbl sink_methods = {.QueryInterface = sink_query, .AddRef = sink_add,
                                   .Release = sink_release, .Write = sink_write};
static IStream sink = {&sink_methods};

static DWORD activate(DWORD sequence) {
    IStream* stream;
    HR(CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IStream, (void**)&stream));
    DWORD data[4], read;
    if (apartment_thread) {
        ULARGE_INTEGER count = {.QuadPart = sizeof(data)}, sent, received;
        copying = TRUE;
        HR(IStream_CopyTo(stream, &sink, count, &sent, &received));
        copying = FALSE;
        CHECK(sent.QuadPart == sizeof(data) && received.QuadPart == sizeof(data));
        CopyMemory(data, copied, sizeof(data));
        read = sizeof(data);
    } else HR(IStream_Read(stream, data, sizeof(data), &read));
    CHECK(read == sizeof(data) && data[0] && data[0] != GetCurrentProcessId() && data[1] == sequence);
    LUID logon = process_logon();
    if (service_logon) CHECK(data[2] == service_logon && !data[3] && logon.LowPart != data[2]);
    else CHECK(data[2] == logon.LowPart && data[3] == (DWORD)logon.HighPart);
    IStream_Release(stream);
    return data[0];
}

static const WCHAR class_key[] = L"Software\\Classes\\CLSID\\{D730A683-E8ED-4DCE-B330-847436250135}";
#define APP_ID L"{6BA926B9-4DF1-4629-A0E1-FA9400CCFA9A}"
static const WCHAR app_key[] = L"Software\\Classes\\AppID\\" APP_ID;

static void set_string(HKEY key, const WCHAR* name, const WCHAR* value) {
    CHECK(!RegSetValueExW(key, name, 0, REG_SZ, (const BYTE*)value, (lstrlenW(value) + 1) * sizeof(WCHAR)));
}

static void surrogate(void) {
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    while (n && path[n-1] != '\\') --n;
    CHECK(n && n + ARRAYSIZE(L"com_surrogate.dll") <= MAX_PATH);
    lstrcpyW(path + n, L"com_surrogate.dll");
    HKEY cls, server, app;
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, class_key, &cls));
    set_string(cls, L"AppID", APP_ID);
    CHECK(!RegCreateKeyW(cls, L"InprocServer32", &server));
    set_string(server, NULL, path);
    set_string(server, L"ThreadingModel", L"Both");
    RegCloseKey(server);
    RegCloseKey(cls);
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, app_key, &app));
    set_string(app, L"DllSurrogate", L"");
    RegCloseKey(app);
    DWORD pid = activate(1);
    CHECK(activate(2) == pid);
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, class_key));
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, app_key));
}

static void check_filter(void) {
    HANDLE token;
    DWORD filtered, size;
    union { TOKEN_GROUPS groups; BYTE storage[128]; } list;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenHasRestrictions, &filtered, sizeof(filtered), &size) && filtered);
    CHECK(GetTokenInformation(token, TokenRestrictedSids, &list, sizeof(list), &size));
    CHECK(list.groups.GroupCount == 1 && IsWellKnownSid(list.groups.Groups[0].Sid, WinRestrictedCodeSid));
    CloseHandle(token);
    HKEY key;
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_QUERY_VALUE, &key));
    RegCloseKey(key);
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_SET_VALUE, &key) == ERROR_ACCESS_DENIED);
}

// Only the unrestricted parent sets up the class and SCM configuration.
// The filtered child returns the PID read from the marshaled stream.
static DWORD restricted_client(BOOL service) {
    HKEY key;
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_SET_VALUE, &key));
    RegCloseKey(key);
    HANDLE primary, token;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, &primary));
    DWORD sid[] = {0x101, 0x05000000, SECURITY_RESTRICTED_CODE_RID};
    SID_AND_ATTRIBUTES restriction = {sid, 0};
    CHECK(CreateRestrictedToken(primary, WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL,
                                1, &restriction, &token));
    CloseHandle(primary);
    WCHAR path[MAX_PATH], desktop[] = L"com_local.exe --filtered", svc[] = L"com_local.exe --filtered-service";
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    STARTUPINFOW startup = {sizeof(startup)};
    PROCESS_INFORMATION child;
    CHECK(CreateProcessAsUserW(token, path, service ? svc : desktop, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child));
    CloseHandle(token);
    CloseHandle(child.hThread);
    CHECK(WaitForSingleObject(child.hProcess, 12000) == WAIT_OBJECT_0);
    DWORD pid;
    CHECK(GetExitCodeProcess(child.hProcess, &pid));
    CloseHandle(child.hProcess);
    if (pid <= 1 || pid == STILL_ACTIVE || (pid & 0x80000000)) fail("filtered client", pid);
    return pid;
}

static void stop_desktop(DWORD pid) {
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(process);
    DWORD session;
    CHECK(ProcessIdToSessionId(pid, &session) && session == 1);
    CHECK(SetEvent(stop));
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(process, &code) && !code);
    CloseHandle(process);
}

static void cold(BOOL restricted) {
    WCHAR command[MAX_PATH + 16] = L"\"";
    DWORD n = GetModuleFileNameW(NULL, command + 1, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    command[n + 1] = '"';
    command[n + 2] = 0;
    if (restricted) lstrcatW(command, L" --filtered");
    HKEY cls, server;
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, class_key, &cls));
    CHECK(!RegCreateKeyW(cls, L"LocalServer32", &server));
    set_string(server, NULL, command);
    RegCloseKey(server);
    RegCloseKey(cls);
    if (restricted) restricted_client(FALSE);
    else {
        DWORD pid = activate(1);
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
        CHECK(activate(2) == pid);
        stop_desktop(pid);
    }
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, class_key));
}

static void client(void) {
    WCHAR path[MAX_PATH], mta[] = L"com_local.exe -Embedding", sta[] = L"com_local.exe --sta -Embedding";
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    static STARTUPINFOW startup = {sizeof(startup)};
    PROCESS_INFORMATION child;
    CHECK(CreateProcessW(path, apartment_thread ? sta : mta, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child));
    CloseHandle(child.hThread);
    HANDLE wait[] = {ready, child.hProcess};
    CHECK(WaitForMultipleObjects(2, wait, FALSE, 8000) == WAIT_OBJECT_0);
    CHECK(activate(1) == child.dwProcessId);
    CHECK(activate(2) == child.dwProcessId);
    CHECK(SetEvent(stop));
    CHECK(WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(child.hProcess, &code) && !code);
    CloseHandle(child.hProcess);
}

static void revoked(void) {
    IClassFactory* stale;
    HRESULT hr = CoGetClassObject(&clsid, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void**)&stale);
    if (hr != REGDB_E_CLASSNOTREG) fail("revoked class", hr);
}

static WCHAR service_name[] = L"NtemuComService";

static DWORD WINAPI control(DWORD code, DWORD type, void* data, void* context) {
    if (code == SERVICE_CONTROL_INTERROGATE) return ERROR_SUCCESS;
    if (code != SERVICE_CONTROL_STOP) return ERROR_CALL_NOT_IMPLEMENTED;
    return SetEvent(context) ? ERROR_SUCCESS : GetLastError();
}

static void WINAPI service_main(DWORD argc, WCHAR** argv) {
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(stop);
    SERVICE_STATUS_HANDLE handle = RegisterServiceCtrlHandlerExW(service_name, control, stop);
    CHECK(handle);
    SERVICE_STATUS status = {SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING, 0, 0, 0, 1, 10000};
    CHECK(SetServiceStatus(handle, &status));
    HR(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    DWORD cookie = register_class();
    status.dwCurrentState = SERVICE_RUNNING;
    status.dwControlsAccepted = SERVICE_ACCEPT_STOP;
    status.dwCheckPoint = status.dwWaitHint = 0;
    CHECK(SetServiceStatus(handle, &status));
    CHECK(WaitForSingleObject(stop, 15000) == WAIT_OBJECT_0);
    HR(CoRevokeClassObject(cookie));
    CoUninitialize();
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    CHECK(SetServiceStatus(handle, &status));
    CloseHandle(stop);
}

static DWORD service_state(SC_HANDLE service, DWORD expected) {
    SERVICE_STATUS_PROCESS s;
    DWORD size;
    for (int i = 0; i < 200; ++i) {
        CHECK(QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE*)&s, sizeof(s), &size));
        if (s.dwCurrentState == SERVICE_STOPPED && s.dwWin32ExitCode) fail("service exit", s.dwWin32ExitCode);
        if (s.dwCurrentState == expected) return s.dwProcessId;
        CHECK(s.dwCurrentState != SERVICE_STOPPED);
        Sleep(25);
    }
    fail("service state", s.dwCurrentState);
}

static void local_service(const WCHAR* account, DWORD logon, BOOL restricted) {
    service_logon = logon;
    WCHAR image[MAX_PATH + 16] = L"\"";
    DWORD n = GetModuleFileNameW(NULL, image + 1, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    lstrcpyW(image + n + 1, L"\" --host");
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    CHECK(scm);
    // No SERVICE_START on the client handle: COM must go through SCM itself.
    SC_HANDLE service = CreateServiceW(scm, service_name, service_name,
        SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, image, NULL, NULL, NULL, account, NULL);
    CHECK(service);
    SERVICE_SID_INFO sid = {1 /* SERVICE_SID_TYPE_UNRESTRICTED */};
    CHECK(ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid));
    HKEY cls, app;
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, class_key, &cls));
    set_string(cls, L"AppID", APP_ID);
    RegCloseKey(cls);
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, app_key, &app));
    set_string(app, L"LocalService", service_name);
    RegCloseKey(app);
    SERVICE_STATUS status;
    CHECK(QueryServiceStatus(service, &status));
    CHECK(status.dwCurrentState == SERVICE_STOPPED && status.dwWin32ExitCode == ERROR_SERVICE_NEVER_STARTED);
    DWORD pid = restricted ? restricted_client(TRUE) : activate(1);
    CHECK(service_state(service, SERVICE_RUNNING) == pid);
    if (!restricted) CHECK(activate(2) == pid);
    CHECK(ControlService(service, SERVICE_CONTROL_STOP, &status));
    service_state(service, SERVICE_STOPPED);
    CHECK(DeleteService(service));
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, class_key));
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, app_key));
    revoked();
}

void mainCRTStartup(void) {
    const WCHAR* args = GetCommandLineW();
    DWORD length = lstrlenW(args);
    if (length >= 7 && !lstrcmpiW(args + length - 7, L" --host")) {
        service_host = TRUE;
        SERVICE_TABLE_ENTRYW table[] = {{service_name, service_main}, {NULL, NULL}};
        CHECK(StartServiceCtrlDispatcherW(table));
        ExitProcess(0);
    }
    BOOL server = length >= 11 && !lstrcmpiW(args + length - 11, L" -Embedding");
    if ((length >= 6 && !lstrcmpiW(args + length - 6, L" --sta")) ||
        (length >= 17 && !lstrcmpiW(args + length - 17, L" --sta -Embedding")))
        apartment_thread = GetCurrentThreadId();
    HR(CoInitializeEx(NULL, apartment_thread ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED));
    if (length >= 22 && !lstrcmpiW(args + length - 22, L" --filtered -Embedding")) {
        check_filter();
        stop = OpenEventW(SYNCHRONIZE, FALSE, L"ntemu.com.filtered.stop");
        CHECK(stop);
        DWORD cookie = register_class();
        CHECK(WaitForSingleObject(stop, 15000) == WAIT_OBJECT_0);
        HR(CoRevokeClassObject(cookie));
        CloseHandle(stop);
        CoUninitialize();
        ExitProcess(0);
    }
    BOOL filtered_service = length >= 19 && !lstrcmpiW(args + length - 19, L" --filtered-service");
    if (filtered_service || (length >= 11 && !lstrcmpiW(args + length - 11, L" --filtered"))) {
        check_filter();
        if (filtered_service) service_logon = 0x3e7;
        else {
            // KERNELBASE selects BaseNamedObjects\\Restricted for both
            // processes. The registering parent uses a different directory.
            stop = CreateEventW(NULL, TRUE, FALSE, L"ntemu.com.filtered.stop");
            CHECK(stop);
        }
        DWORD pid = activate(1);
        CHECK(activate(2) == pid);
        check_filter();
        if (!filtered_service) {
            stop_desktop(pid);
            CloseHandle(stop);
        }
        CoUninitialize();
        ExitProcess(pid);
    }
    ready = CreateEventW(NULL, TRUE, FALSE, L"ntemu.com.ready");
    stop = CreateEventW(NULL, TRUE, FALSE, L"ntemu.com.stop");
    CHECK(ready && stop);
    if (server) serve();
    else if (length >= 13 && !lstrcmpiW(args + length - 13, L" --restricted")) {
        cold(TRUE);
        revoked();
        out("com restricted ok\n");
    } else if (length >= 21 && !lstrcmpiW(args + length - 21, L" --restricted-service")) {
        local_service(NULL, 0x3e7, TRUE);
        out("com restricted service ok\n");
    } else if (length >= 10 && !lstrcmpiW(args + length - 10, L" --service")) {
        local_service(NULL, 0x3e7, FALSE);
        out("com service ok\n");
    } else if (length >= 8 && !lstrcmpiW(args + length - 8, L" --local")) {
        local_service(L"NT AUTHORITY\\LocalService", 0x3e5, FALSE);
        out("com localservice ok\n");
    } else if (length >= 10 && !lstrcmpiW(args + length - 10, L" --network")) {
        local_service(L"NT AUTHORITY\\NetworkService", 0x3e4, FALSE);
        out("com networkservice ok\n");
    } else if (length >= 12 && !lstrcmpiW(args + length - 12, L" --surrogate")) {
        surrogate();
        out("com surrogate ok\n");
    } else {
        if (length >= 7 && !lstrcmpiW(args + length - 7, L" --cold")) cold(FALSE);
        else client();
        revoked();
        out(apartment_thread ? "com sta ok\n" : "com local ok\n");
    }
    CloseHandle(ready);
    CloseHandle(stop);
    CoUninitialize();
    ExitProcess(0);
}
#endif
