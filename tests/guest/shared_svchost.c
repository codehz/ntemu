#include <windows.h>
#include <winsvc.h>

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

static void configure(HKEY services, const WCHAR* name) {
    static const WCHAR image[] = L"%SystemRoot%\\System32\\svchost.exe -k NtemuSharedTest";
    static const WCHAR account[] = L"LocalSystem";
    static const WCHAR dll[] = L"%SystemRoot%\\System32\\shared_service.dll";
    DWORD type = SERVICE_WIN32_SHARE_PROCESS, start = SERVICE_DEMAND_START, one = 1;
    HKEY key, parameters;
    DWORD disposition;
    REG(RegCreateKeyExW(services, name, 0, NULL, 0, KEY_WRITE, NULL, &key, &disposition));
    if (disposition != REG_CREATED_NEW_KEY) fail("service already exists", disposition);
    VALUE(key, L"Type", REG_DWORD, type);
    VALUE(key, L"Start", REG_DWORD, start);
    VALUE(key, L"ErrorControl", REG_DWORD, one);
    VALUE(key, L"ImagePath", REG_EXPAND_SZ, image);
    VALUE(key, L"ObjectName", REG_SZ, account);
    VALUE(key, L"SvcHostSplitDisable", REG_DWORD, one);
    VALUE(key, L"ServiceSidType", REG_DWORD, one);
    REG(RegCreateKeyExW(key, L"Parameters", 0, NULL, 0, KEY_SET_VALUE, NULL, &parameters, NULL));
    VALUE(parameters, L"ServiceDll", REG_EXPAND_SZ, dll);
    REG(RegCloseKey(parameters));
    REG(RegCloseKey(key));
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
            if ((target == SERVICE_RUNNING) != (s.dwProcessId != 0)) fail("invalid PID", s.dwProcessId);
            return s.dwProcessId;
        }
        if (target == SERVICE_RUNNING ? s.dwCurrentState != SERVICE_START_PENDING :
            s.dwCurrentState != SERVICE_RUNNING && s.dwCurrentState != SERVICE_STOP_PENDING)
            fail("unexpected state", s.dwCurrentState);
        Sleep(25);
    }
    fail("state timeout", s.dwCurrentState);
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
    static const WCHAR members[] = L"NtemuSharedA\0NtemuSharedB\0";
    HKEY groups, services;
    REG(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost",
                      0, KEY_SET_VALUE, &groups));
    VALUE(groups, L"NtemuSharedTest", REG_MULTI_SZ, members);
    REG(RegCloseKey(groups));
    REG(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_CREATE_SUB_KEY, &services));
    configure(services, L"NtemuSharedA");
    configure(services, L"NtemuSharedB");
    REG(RegCloseKey(services));

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm);
    DWORD access = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP;
    SC_HANDLE a = OpenServiceW(scm, L"NtemuSharedA", access);
    CHECK(a);
    SC_HANDLE b = OpenServiceW(scm, L"NtemuSharedB", access);
    CHECK(b);
    CHECK(StartServiceW(a, 0, NULL));
    DWORD pid = await_state(a, SERVICE_RUNNING);
    if (pid == GetCurrentProcessId()) fail("client PID", pid);
    await_state(b, SERVICE_STOPPED);
    CHECK(StartServiceW(b, 0, NULL));
    DWORD second = await_state(b, SERVICE_RUNNING);
    if (second != pid) fail("B has a separate host", second);
    if (await_state(a, SERVICE_RUNNING) != pid) fail("A changed host", pid);
    stop(a, L"C:\\A.stop", pid);
    if (await_state(b, SERVICE_RUNNING) != pid) fail("B changed host", pid);
    if (GetFileAttributesW(L"C:\\B.stop") != INVALID_FILE_ATTRIBUTES) fail("B stopped with A", pid);
    stop(b, L"C:\\B.stop", pid);
    CHECK(CloseServiceHandle(b));
    CHECK(CloseServiceHandle(a));
    CHECK(CloseServiceHandle(scm));
    out("shared svchost ok\n");
    ExitProcess(0);
}
