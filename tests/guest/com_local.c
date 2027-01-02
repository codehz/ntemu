// Exercise stock COM registration and standard marshaling between two processes.
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <winsvc.h>
#include <sddl.h>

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
static DWORD active_session(void) {
    DWORD session = WTSGetActiveConsoleSessionId();
    CHECK(session && session != 0xffffffff);
    return session;
}

static LUID process_logon(void) {
    HANDLE token;
    DWORD session, size;
    TOKEN_STATISTICS stats;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &size));
    CHECK(session == (service_host ? 0 : active_session()));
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

static void process_sid(DWORD* sid) {
    HANDLE token;
    DWORD size;
    union { TOKEN_USER user; BYTE storage[128]; } info;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenUser, &info, sizeof(info), &size));
    CHECK(CopySid(SECURITY_MAX_SID_SIZE, sid, info.user.User.Sid));
    CloseHandle(token);
}

static HRESULT WINAPI create(IClassFactory* self, IUnknown* outer, REFIID iid, void** result) {
    if (apartment_thread) CHECK(GetCurrentThreadId() == apartment_thread);
    *result = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    IStream* stream;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (FAILED(hr)) return hr;
    LUID logon = process_logon();
    DWORD data[4 + SECURITY_MAX_SID_SIZE / 4] = {GetCurrentProcessId(), InterlockedIncrement(&serial), logon.LowPart, logon.HighPart};
    process_sid(data + 4);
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
static DWORD copied[4 + SECURITY_MAX_SID_SIZE / 4];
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
    DWORD data[4 + SECURITY_MAX_SID_SIZE / 4], read;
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
    else {
        DWORD local[SECURITY_MAX_SID_SIZE / 4];
        process_sid(local);
        CHECK(data[2] == logon.LowPart && data[3] == (DWORD)logon.HighPart);
        CHECK(EqualSid(local, data + 4));
    }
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

static void check_filter(BOOL low) {
    HANDLE token;
    DWORD filtered, size;
    union { TOKEN_GROUPS groups; BYTE storage[128]; } list;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenHasRestrictions, &filtered, sizeof(filtered), &size) && filtered);
    CHECK(GetTokenInformation(token, TokenRestrictedSids, &list, sizeof(list), &size));
    if (low) {
        CHECK(!list.groups.GroupCount);
        DWORD package;
        CHECK(GetTokenInformation(token, TokenIsAppContainer, &package, sizeof(package), &size) && !package);
        union { TOKEN_MANDATORY_LABEL label; BYTE storage[64]; } info;
        CHECK(GetTokenInformation(token, TokenIntegrityLevel, &info, sizeof(info), &size));
        CHECK(IsWellKnownSid(info.label.Label.Sid, WinLowLabelSid));
    } else CHECK(list.groups.GroupCount == 1 && IsWellKnownSid(list.groups.Groups[0].Sid, WinRestrictedCodeSid));
    CloseHandle(token);
    HKEY key;
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_QUERY_VALUE, &key));
    RegCloseKey(key);
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_SET_VALUE, &key) == ERROR_ACCESS_DENIED);
}

enum Client { Desktop, Filtered, Container, Lpac, Low, RunLocal, RunNetwork, RunInteractive, UnknownAccount };
static DWORD package_sid[] = {0x801, 0x0f000000, 2, 11, 22, 33, 44, 55, 66, 77};
#define PACKAGE L"S-1-15-2-11-22-33-44-55-66-77"

static void check_container(BOOL lpac) {
    HANDLE token;
    DWORD value, size;
    union { TOKEN_APPCONTAINER_INFORMATION info; BYTE storage[96]; } id;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenIsAppContainer, &value, sizeof(value), &size) && value);
    CHECK(GetTokenInformation(token, TokenIsLessPrivilegedAppContainer, &value, sizeof(value), &size) && value == lpac);
    CHECK(GetTokenInformation(token, TokenAppContainerSid, &id, sizeof(id), &size));
    CHECK(EqualSid(id.info.TokenAppContainer, package_sid));
    CloseHandle(token);
    HKEY key;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, app_key, 0, KEY_SET_VALUE, &key) == ERROR_ACCESS_DENIED);
}

static DWORD child_result(PROCESS_INFORMATION child) {
    CloseHandle(child.hThread);
    CHECK(WaitForSingleObject(child.hProcess, 12000) == WAIT_OBJECT_0);
    DWORD pid;
    CHECK(GetExitCodeProcess(child.hProcess, &pid));
    CloseHandle(child.hProcess);
    if (pid <= 1 || pid == STILL_ACTIVE || (pid & 0x80000000)) fail("client exit", pid);
    return pid;
}

static DWORD package_client(BOOL lpac) {
    WCHAR source[MAX_PATH], path[] = L"C:\\com_client.exe";
    WCHAR normal[] = L"com_client.exe --ac", restricted[] = L"com_client.exe --lp";
    DWORD n = GetModuleFileNameW(NULL, source, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    HANDLE input = CreateFileW(source, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(input != INVALID_HANDLE_VALUE);
    HANDLE output = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(output != INVALID_HANDLE_VALUE);
    static BYTE buffer[16384];
    for (;;) {
        DWORD read, written;
        CHECK(ReadFile(input, buffer, sizeof(buffer), &read, NULL));
        if (!read) break;
        CHECK(WriteFile(output, buffer, read, &written, NULL) && written == read);
    }
    CloseHandle(input);
    CloseHandle(output);
    PSECURITY_DESCRIPTOR sd;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:(A;;FA;;;BA)(A;;GRGX;;;WD)(A;;GRGX;;;" PACKAGE L")", SDDL_REVISION_1, &sd, NULL));
    CHECK(SetFileSecurityW(path, DACL_SECURITY_INFORMATION, sd));
    LocalFree(sd);
    struct { PSID sid; SID_AND_ATTRIBUTES* caps; DWORD count, reserved; } security = {package_sid};
    WCHAR* names[] = {L"lpacCom", L"registryRead", L"lpacIdentityServices"};
    DWORD group[16], capabilities[ARRAYSIZE(names)][16];
    SID_AND_ATTRIBUTES caps[ARRAYSIZE(names)];
    if (lpac) {
        typedef LONG (WINAPI *Derive)(void*, PSID, PSID);
        Derive derive = (Derive)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDeriveCapabilitySidsFromName");
        for (DWORD i = 0; i < ARRAYSIZE(names); ++i) {
            WORD bytes = lstrlenW(names[i]) * sizeof(WCHAR);
            struct { WORD len, max; WCHAR* name; } string = {bytes, bytes + 2, names[i]};
            CHECK(derive && !derive(&string, group, capabilities[i]));
            caps[i] = (SID_AND_ATTRIBUTES){capabilities[i], SE_GROUP_ENABLED};
        }
        security.caps = caps;
        security.count = ARRAYSIZE(caps);
    }
    // Use the native LowBox factory for an unpackaged executable. No
    // installation, profile registration or package repository is involved.
    typedef HRESULT (WINAPI *CreateContainer)(HANDLE, void*, HANDLE*);
    CreateContainer create_token = (CreateContainer)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"),
                                                                  "CreateAppContainerToken");
    HANDLE token = NULL;
    CHECK(create_token);
    HR(create_token(NULL, &security, &token));
    CHECK(token);
    STARTUPINFOEXW startup = {0};
    startup.StartupInfo.cb = sizeof(startup);
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    startup.lpAttributeList = LocalAlloc(LPTR, size);
    CHECK(InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &size));
    // Verify the child's actual LPAC state with unrelated policy bits set.
    DWORD opt_out = lpac ? 0xffffffffu : 2u;
    CHECK(UpdateProcThreadAttribute(startup.lpAttributeList, 0,
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &opt_out, sizeof(opt_out), NULL, NULL));
    PROCESS_INFORMATION child;
    CHECK(CreateProcessAsUserW(token, path, lpac ? restricted : normal, NULL, NULL, FALSE,
                               EXTENDED_STARTUPINFO_PRESENT, NULL, L"C:\\", &startup.StartupInfo, &child));
    CloseHandle(token);
    DeleteProcThreadAttributeList(startup.lpAttributeList);
    LocalFree(startup.lpAttributeList);
    DWORD pid = child_result(child);
    CHECK(DeleteFileW(path));
    return pid;
}

// Only the unrestricted parent sets up the class and SCM configuration.
// The filtered child returns the PID read from the marshaled stream.
static DWORD restricted_client(BOOL service, enum Client client) {
    BOOL low = client == Low;
    HKEY key;
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_SET_VALUE, &key));
    RegCloseKey(key);
    HANDLE primary, token;
    DWORD access = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY;
    if (low) access |= TOKEN_ADJUST_DEFAULT;
    CHECK(OpenProcessToken(GetCurrentProcess(), access, &primary));
    DWORD sid[] = {0x101, 0x05000000, SECURITY_RESTRICTED_CODE_RID};
    SID_AND_ATTRIBUTES restriction = {sid, 0};
    if (low) {
        CHECK(CreateRestrictedToken(primary, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &token));
        DWORD low_sid[] = {0x101, 0x10000000, SECURITY_MANDATORY_LOW_RID};
        TOKEN_MANDATORY_LABEL label = {{low_sid, SE_GROUP_INTEGRITY}};
        CHECK(SetTokenInformation(token, TokenIntegrityLevel, &label, sizeof(label)));
    } else CHECK(CreateRestrictedToken(primary, WRITE_RESTRICTED | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL,
                                       1, &restriction, &token));
    CloseHandle(primary);
    WCHAR path[MAX_PATH], desktop[] = L"com_local.exe --filtered", svc[] = L"com_local.exe --filtered-service";
    WCHAR low_desktop[] = L"com_local.exe --il", low_service[] = L"com_local.exe --il-service";
    WCHAR* command = low ? (service ? low_service : low_desktop) : (service ? svc : desktop);
    DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    STARTUPINFOW startup = {sizeof(startup)};
    PROCESS_INFORMATION child;
    CHECK(CreateProcessAsUserW(token, path, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child));
    CloseHandle(token);
    return child_result(child);
}

// activate() already compares the full logon LUID returned by the factory.
// Check the actual process behind that PID on each activation as well.
static void check_interactive(DWORD pid) {
    DWORD active = active_session(), session, size;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &session) && session == active);
    CHECK(ProcessIdToSessionId(pid, &session) && session == active);
    CHECK(pid != GetCurrentProcessId());
}

static void stop_desktop(DWORD pid) {
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(process);
    DWORD session;
    CHECK(ProcessIdToSessionId(pid, &session) && session == active_session());
    // Cold activation creates a private console, not DcomLaunch's Session 0
    // console or a detached server. Query ProcessConsoleHostProcess by handle.
    typedef LONG (WINAPI *QueryProcess)(HANDLE, ULONG, void*, ULONG, ULONG*);
    QueryProcess query_process = (QueryProcess)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    ULONG_PTR host, own_host;
    CHECK(query_process && !query_process(process, 0x31, &host, sizeof(host), NULL));
    CHECK(!query_process(GetCurrentProcess(), 0x31, &own_host, sizeof(own_host), NULL));
    CHECK(host && host != own_host && host != pid);
    CHECK(ProcessIdToSessionId((DWORD)host, &session) && session == active_session());
    CHECK(SetEvent(stop));
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(process, &code) && !code);
    CloseHandle(process);
}

static void cold(enum Client client) {
    WCHAR command[MAX_PATH + 16] = L"\"";
    DWORD n = GetModuleFileNameW(NULL, command + 1, MAX_PATH);
    CHECK(n && n < MAX_PATH);
    command[n + 1] = '"';
    command[n + 2] = 0;
    if (client == Low || client == Filtered) lstrcatW(command, client == Low ? L" --il" : L" --filtered");
    BOOL service_account = client == RunLocal || client == RunNetwork;
    BOOL run_as = service_account || client == RunInteractive || client == UnknownAccount;
    if (service_account) lstrcatW(command, L" --account");
    HKEY cls, server;
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, class_key, &cls));
    if (run_as) {
        HKEY app;
        set_string(cls, L"AppID", APP_ID);
        CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, app_key, &app));
        set_string(app, L"RunAs", client == RunInteractive ? L"Interactive User" :
                   client == RunLocal ? L"NT AUTHORITY\\LocalService" :
                   client == RunNetwork ? L"NT AUTHORITY\\NetworkService" : L".\\NtemuNoSuchAccount");
        RegCloseKey(app);
    }
    CHECK(!RegCreateKeyW(cls, L"LocalServer32", &server));
    set_string(server, NULL, command);
    RegCloseKey(server);
    RegCloseKey(cls);
    if (client == UnknownAccount) {
        IStream* stream;
        HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IStream, (void**)&stream);
        if (hr != CO_E_RUNAS_LOGON_FAILURE) fail("missing RunAs account", hr);
        CHECK(WaitForSingleObject(ready, 0) == WAIT_TIMEOUT);
    } else if (service_account) {
        PSECURITY_DESCRIPTOR sd;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;BA)(A;;0x100002;;;LS)(A;;0x100002;;;NS)", SDDL_REVISION_1, &sd, NULL));
        SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
        HANDLE finish = CreateEventW(&sa, TRUE, FALSE, L"Global\\ntemu.runas.finish");
        HANDLE done = CreateEventW(&sa, TRUE, FALSE, L"Global\\ntemu.runas.done");
        LocalFree(sd);
        CHECK(finish && done);
        service_logon = client == RunLocal ? 0x3e5 : 0x3e4;
        DWORD pid = activate(1);
        CHECK(activate(2) == pid);
        CHECK(SetEvent(finish));
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0);
        CloseHandle(finish);
        CloseHandle(done);
    } else if (client == Filtered || client == Low) restricted_client(FALSE, client);
    else {
        DWORD pid = activate(1);
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
        if (client == RunInteractive) check_interactive(pid);
        CHECK(activate(2) == pid);
        if (client == RunInteractive) check_interactive(pid);
        stop_desktop(pid);
    }
    CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, class_key));
    if (run_as) CHECK(!RegDeleteTreeW(HKEY_LOCAL_MACHINE, app_key));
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
    GUID appid;
    HR(CLSIDFromString(APP_ID, &appid));
    HR(CoInitializeSecurity((PSECURITY_DESCRIPTOR)&appid, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                            RPC_C_IMP_LEVEL_IDENTIFY, NULL, EOAC_APPID, NULL));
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

static void local_service(const WCHAR* account, DWORD logon, enum Client client) {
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
    CHECK(!RegCreateKeyW(HKEY_LOCAL_MACHINE, app_key, &app));
    set_string(app, L"LocalService", service_name);
    if (client == Container || client == Lpac) {
        PSECURITY_DESCRIPTOR sd;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;KA;;;BA)(A;;KR;;;WD)(A;;KR;;;" PACKAGE L")", SDDL_REVISION_1, &sd, NULL));
        CHECK(!RegSetKeySecurity(cls, DACL_SECURITY_INFORMATION, sd));
        CHECK(!RegSetKeySecurity(app, DACL_SECURITY_INFORMATION, sd));
        LocalFree(sd);
    }
    if (client == Container || client == Lpac || client == Low) {
        PSECURITY_DESCRIPTOR sd;
        DWORD size;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            client == Low ? L"O:SYG:SYD:(A;;0xb;;;WD)S:(ML;;NX;;;LW)" :
            L"O:SYG:SYD:(A;;0xb;;;WD)(A;;0xb;;;" PACKAGE L")S:(ML;;NX;;;LW)", SDDL_REVISION_1, &sd, &size));
        CHECK(!RegSetValueExW(app, L"LaunchPermission", 0, REG_BINARY, sd, size));
        LocalFree(sd);
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            client == Low ? L"O:SYG:SYD:(A;;0x3;;;WD)S:(ML;;NX;;;LW)" :
            L"O:SYG:SYD:(A;;0x3;;;WD)(A;;0x3;;;" PACKAGE L")S:(ML;;NX;;;LW)", SDDL_REVISION_1, &sd, &size));
        CHECK(!RegSetValueExW(app, L"AccessPermission", 0, REG_BINARY, sd, size));
        LocalFree(sd);
    }
    RegCloseKey(cls);
    RegCloseKey(app);
    SERVICE_STATUS status;
    CHECK(QueryServiceStatus(service, &status));
    CHECK(status.dwCurrentState == SERVICE_STOPPED && status.dwWin32ExitCode == ERROR_SERVICE_NEVER_STARTED);
    DWORD pid = client == Desktop ? activate(1) : client == Container || client == Lpac ?
                package_client(client == Lpac) : restricted_client(TRUE, client);
    CHECK(service_state(service, SERVICE_RUNNING) == pid);
    if (client == Desktop) CHECK(activate(2) == pid);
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
    BOOL low_host = length >= 16 && !lstrcmpiW(args + length - 16, L" --il -Embedding");
    if (low_host || (length >= 22 && !lstrcmpiW(args + length - 22, L" --filtered -Embedding"))) {
        check_filter(low_host);
        stop = OpenEventW(SYNCHRONIZE, FALSE, L"ntemu.com.filtered.stop");
        CHECK(stop);
        DWORD cookie = register_class();
        CHECK(WaitForSingleObject(stop, 15000) == WAIT_OBJECT_0);
        HR(CoRevokeClassObject(cookie));
        CloseHandle(stop);
        CoUninitialize();
        ExitProcess(0);
    }
    BOOL lpac = length >= 5 && !lstrcmpiW(args + length - 5, L" --lp");
    if (lpac || (length >= 5 && !lstrcmpiW(args + length - 5, L" --ac"))) {
        check_container(lpac);
        service_logon = 0x3e7;
        DWORD pid = activate(1);
        CHECK(activate(2) == pid);
        check_container(lpac);
        CoUninitialize();
        ExitProcess(pid);
    }
    BOOL low_service = length >= 13 && !lstrcmpiW(args + length - 13, L" --il-service");
    BOOL low = low_service || (length >= 5 && !lstrcmpiW(args + length - 5, L" --il"));
    if (length >= 21 && !lstrcmpiW(args + length - 21, L" --account -Embedding")) {
        service_host = TRUE;
        stop = OpenEventW(SYNCHRONIZE, FALSE, L"Global\\ntemu.runas.finish");
        HANDLE done = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Global\\ntemu.runas.done");
        CHECK(stop && done);
        DWORD cookie = register_class();
        CHECK(WaitForSingleObject(stop, 10000) == WAIT_OBJECT_0);
        HR(CoRevokeClassObject(cookie));
        CoUninitialize();
        CHECK(SetEvent(done));
        CloseHandle(done);
        CloseHandle(stop);
        ExitProcess(0);
    }
    BOOL filtered_service = low_service || (length >= 19 && !lstrcmpiW(args + length - 19, L" --filtered-service"));
    if (low || filtered_service || (length >= 11 && !lstrcmpiW(args + length - 11, L" --filtered"))) {
        check_filter(low);
        if (filtered_service) service_logon = 0x3e7;
        else {
            // KERNELBASE selects BaseNamedObjects\\Restricted for both
            // processes. The registering parent uses a different directory.
            stop = CreateEventW(NULL, TRUE, FALSE, L"ntemu.com.filtered.stop");
            CHECK(stop);
        }
        DWORD pid = activate(1);
        CHECK(activate(2) == pid);
        check_filter(low);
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
    else if (length >= 8 && !lstrcmpiW(args + length - 8, L" --runas")) {
        cold(RunLocal);
        revoked();
        out("com runas ok\n");
    } else if (length >= 16 && !lstrcmpiW(args + length - 16, L" --runas-network")) {
        cold(RunNetwork);
        revoked();
        out("com runas-network ok\n");
    } else if (length >= 20 && !lstrcmpiW(args + length - 20, L" --runas-interactive")) {
        cold(RunInteractive);
        revoked();
        out("com runas-interactive ok\n");
    } else if (length >= 16 && !lstrcmpiW(args + length - 16, L" --runas-missing")) {
        cold(UnknownAccount);
        revoked();
        out("com runas-missing ok\n");
    } else if (length >= 13 && !lstrcmpiW(args + length - 13, L" --restricted")) {
        cold(Filtered);
        revoked();
        out("com restricted ok\n");
    } else if (length >= 6 && !lstrcmpiW(args + length - 6, L" --low")) {
        cold(Low);
        revoked();
        out("com low ok\n");
    } else if (length >= 14 && !lstrcmpiW(args + length - 14, L" --low-service")) {
        local_service(NULL, 0x3e7, Low);
        out("com low-service ok\n");
    } else if (length >= 12 && !lstrcmpiW(args + length - 12, L" --container")) {
        local_service(NULL, 0x3e7, Container);
        out("com container ok\n");
    } else if (length >= 7 && !lstrcmpiW(args + length - 7, L" --lpac")) {
        local_service(NULL, 0x3e7, Lpac);
        out("com lpac ok\n");
    } else if (length >= 21 && !lstrcmpiW(args + length - 21, L" --restricted-service")) {
        local_service(NULL, 0x3e7, Filtered);
        out("com restricted service ok\n");
    } else if (length >= 10 && !lstrcmpiW(args + length - 10, L" --service")) {
        local_service(NULL, 0x3e7, Desktop);
        out("com service ok\n");
    } else if (length >= 8 && !lstrcmpiW(args + length - 8, L" --local")) {
        local_service(L"NT AUTHORITY\\LocalService", 0x3e5, Desktop);
        out("com localservice ok\n");
    } else if (length >= 10 && !lstrcmpiW(args + length - 10, L" --network")) {
        local_service(L"NT AUTHORITY\\NetworkService", 0x3e4, Desktop);
        out("com networkservice ok\n");
    } else if (length >= 12 && !lstrcmpiW(args + length - 12, L" --surrogate")) {
        surrogate();
        out("com surrogate ok\n");
    } else {
        if (length >= 7 && !lstrcmpiW(args + length - 7, L" --cold")) cold(Desktop);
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
