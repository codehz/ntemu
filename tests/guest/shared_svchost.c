#include "shared/classes.h"

static BOOL com;

#define CHECK(call) do { if (!(call)) fail(#call, GetLastError()); } while (0)
#define REG(call) do { LONG error = (call); if (error) fail(#call, error); } while (0)
#define VALUE(key, name, kind, data) REG(RegSetValueExW(key, name, 0, kind, (const BYTE*)&data, sizeof(data)))

static void out(const char* text) {
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenA(text), &written, NULL);
}

static __declspec(noreturn) void fail(const char* reason, DWORD code) {
    char digits[11];
    char* p = digits + 10;
    *p = 0;
    do {
        *--p = '0' + code % 10;
        code /= 10;
    } while (code);
    out(reason);
    out(": ");
    out(p);
    out("\n");
    ExitProcess(1);
}

static void register_class(const WCHAR* name, int index) {
    // Each class uses its own CLSID as its AppID.
    WCHAR guid[39], path[80] = L"Software\\Classes\\CLSID\\";
    CHECK(StringFromGUID2(&shared_classes[index], guid, ARRAYSIZE(guid)));
    HKEY key;
    REG(RegCreateKeyW(HKEY_LOCAL_MACHINE, lstrcatW(path, guid), &key));
    VALUE(key, L"AppID", REG_SZ, guid);
    REG(RegCloseKey(key));
    lstrcpyW(path, L"Software\\Classes\\AppID\\");
    REG(RegCreateKeyW(HKEY_LOCAL_MACHINE, lstrcatW(path, guid), &key));
    REG(RegSetValueExW(key, L"LocalService", 0, REG_SZ, (const BYTE*)name, (lstrlenW(name) + 1) * sizeof(WCHAR)));
    REG(RegCloseKey(key));
}

static DWORD activate(DWORD index, DWORD serial) {
    IStream* stream;
    HRESULT hr = CoCreateInstance(&shared_classes[index], NULL, CLSCTX_LOCAL_SERVER, &IID_IStream, (void**)&stream);
    if (FAILED(hr)) fail("CoCreateInstance", hr);
    DWORD data[3], bytes;
    hr = IStream_Read(stream, data, sizeof(data), &bytes);
    IStream_Release(stream);
    if (FAILED(hr) || bytes != sizeof(data)) fail("IStream::Read", hr);
    if (data[1] != index || data[2] != serial) fail("wrong shared factory", data[1]);
    return data[0];
}

static SC_HANDLE configure(SC_HANDLE scm, HKEY services, const WCHAR* name) {
    static const WCHAR image[] = L"%SystemRoot%\\System32\\svchost.exe -k NtemuSharedTest";
    static const WCHAR dll[] = L"%SystemRoot%\\System32\\shared_service.dll";
    DWORD access = SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE;
    if (!com) access |= SERVICE_START;
    SC_HANDLE service = CreateServiceW(scm, name, name, access, SERVICE_WIN32_SHARE_PROCESS,
                                       SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, image,
                                       NULL, NULL, NULL, NULL, NULL);
    CHECK(service);

    DWORD one = 1;
    SERVICE_SID_INFO sid = {1 /* SERVICE_SID_TYPE_UNRESTRICTED */};
    HKEY key, parameters;
    REG(RegOpenKeyExW(services, name, 0, KEY_WRITE, &key));
    VALUE(key, L"SvcHostSplitDisable", REG_DWORD, one);
    CHECK(ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid));
    REG(RegCreateKeyExW(key, L"Parameters", 0, NULL, 0, KEY_SET_VALUE, NULL, &parameters, NULL));
    VALUE(parameters, L"ServiceDll", REG_EXPAND_SZ, dll);
    if (com) VALUE(parameters, L"ServiceMain", REG_SZ, L"ComServiceMain");
    REG(RegCloseKey(parameters));
    REG(RegCloseKey(key));
    return service;
}

static DWORD await_state(SC_HANDLE service, DWORD target) {
    SERVICE_STATUS_PROCESS s;
    DWORD size;
    for (int i = 0; i < 200; ++i) {
        CHECK(QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE*)&s, sizeof(s), &size));
        if (s.dwCurrentState == SERVICE_STOPPED && s.dwWin32ExitCode)
            fail("service exit", s.dwWin32ExitCode);
        if (s.dwCurrentState == target) {
            if (s.dwServiceType != SERVICE_WIN32_SHARE_PROCESS) fail("service type", s.dwServiceType);
            if (target == SERVICE_RUNNING && !(s.dwControlsAccepted & SERVICE_ACCEPT_STOP))
                fail("STOP not accepted", s.dwControlsAccepted);
            // The SCM only guarantees a valid PID while the service is running here.
            if (target == SERVICE_STOPPED) return 0;
            if (!s.dwProcessId) fail("invalid PID", s.dwProcessId);
            return s.dwProcessId;
        }
        if (s.dwCurrentState == SERVICE_STOPPED) fail("service stopped during startup", s.dwWin32ExitCode);
        Sleep(25);
    }
    fail("state timeout", s.dwCurrentState);
}

// The client owns the empty receipts. LocalSystem can write them, but a
// service-created file's default DACL need not grant this client read access.
static void receipt(const WCHAR* path) {
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
}

static void stop(SC_HANDLE service, const WCHAR* path, DWORD expected_pid) {
    SERVICE_STATUS reply;
    CHECK(ControlService(service, SERVICE_CONTROL_STOP, &reply));
    await_state(service, SERVICE_STOPPED);
    HANDLE file = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    DWORD pid, bytes;
    CHECK(ReadFile(file, &pid, sizeof(pid), &bytes, NULL));
    CHECK(CloseHandle(file));
    if (bytes != sizeof(pid)) fail("short PID receipt", bytes);
    if (pid != expected_pid) fail("DLL PID differs from SCM", pid);
}

void mainCRTStartup(void) {
    const WCHAR* args = GetCommandLineW();
    int length = lstrlenW(args);
    com = length >= 6 && !lstrcmpiW(args + length - 6, L" --com");
    static const WCHAR members[] = L"NtemuSharedA\0NtemuSharedB\0";
    HKEY groups, services;
    REG(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost",
                      0, KEY_SET_VALUE, &groups));
    VALUE(groups, L"NtemuSharedTest", REG_MULTI_SZ, members);
    REG(RegCloseKey(groups));
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    CHECK(scm);
    // Configure both group members after SCM has finished its boot-time
    // database scan; this test measures host sharing, not early activation.
    HANDLE complete = OpenEventW(SYNCHRONIZE, FALSE, L"Global\\SC_AutoStartComplete");
    CHECK(complete);
    CHECK(WaitForSingleObject(complete, 10000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(complete));
    REG(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &services));
    // Both SID policies must be in place before the shared process token is created.
    SC_HANDLE a = configure(scm, services, L"NtemuSharedA");
    SC_HANDLE b = configure(scm, services, L"NtemuSharedB");
    REG(RegCloseKey(services));

    receipt(L"C:\\A.stop");
    receipt(L"C:\\B.stop");
    DWORD first = 0;
    if (com) {
        HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (FAILED(hr)) fail("CoInitializeEx", hr);
        register_class(L"NtemuSharedA", 0);
        register_class(L"NtemuSharedB", 1);
        first = activate(0, 1);
    } else CHECK(StartServiceW(a, 0, NULL));
    DWORD pid = await_state(a, SERVICE_RUNNING);
    if (com && first != pid) fail("A COM PID", first);
    if (pid == GetCurrentProcessId()) fail("client PID", pid);
    // A never-started service can report ERROR_SERVICE_NEVER_STARTED rather than success.
    SERVICE_STATUS initial;
    CHECK(QueryServiceStatus(b, &initial));
    if (initial.dwCurrentState != SERVICE_STOPPED) fail("B started with A", initial.dwCurrentState);
    if (initial.dwServiceType != SERVICE_WIN32_SHARE_PROCESS) fail("service type", initial.dwServiceType);
    if (initial.dwWin32ExitCode && initial.dwWin32ExitCode != ERROR_SERVICE_NEVER_STARTED)
        fail("B initial exit", initial.dwWin32ExitCode);
    if (com) {
        if (activate(1, 1) != pid) fail("B COM PID", pid);
    } else CHECK(StartServiceW(b, 0, NULL));
    DWORD second = await_state(b, SERVICE_RUNNING);
    if (second != pid) fail("B has a separate host", second);
    if (await_state(a, SERVICE_RUNNING) != pid) fail("A changed host", pid);
    stop(a, L"C:\\A.stop", pid);
    if (await_state(b, SERVICE_RUNNING) != pid) fail("B changed host", pid);
    HANDLE pending = CreateFileW(L"C:\\B.stop", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(pending != INVALID_HANDLE_VALUE);
    if (GetFileSize(pending, NULL) != 0) fail("B stopped with A", pid);
    CHECK(CloseHandle(pending));
    if (com && activate(1, 2) != pid) fail("B lost its factory", pid);
    stop(b, L"C:\\B.stop", pid);
    CHECK(DeleteService(b));
    CHECK(DeleteService(a));
    CHECK(CloseServiceHandle(b));
    CHECK(CloseServiceHandle(a));
    CHECK(CloseServiceHandle(scm));
    if (com) CoUninitialize();
    out(com ? "shared com ok\n" : "shared svchost ok\n");
    ExitProcess(0);
}
