#include <windows.h>

// The disposable instance owns the registration. The second generation stays
// running until the native SCM test terminates its manager.
static WCHAR name[] = L"NtemuRestart";
#define CHECK(expr) do { if (!(expr)) ExitProcess(__LINE__); } while (0)

static DWORD WINAPI control(DWORD code, DWORD type, void* data, void* event) {
    if (code == SERVICE_CONTROL_INTERROGATE) return ERROR_SUCCESS;
    if (code != SERVICE_CONTROL_STOP) return ERROR_CALL_NOT_IMPLEMENTED;
    return SetEvent(event) ? ERROR_SUCCESS : GetLastError();
}

static void WINAPI worker(DWORD argc, WCHAR** argv) {
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(event);
    SERVICE_STATUS_HANDLE handle = RegisterServiceCtrlHandlerExW(name, control, event);
    CHECK(handle);
    SERVICE_STATUS status = {SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP};
    CHECK(SetServiceStatus(handle, &status));
    CHECK(WaitForSingleObject(event, INFINITE) == WAIT_OBJECT_0);
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    CHECK(SetServiceStatus(handle, &status));
    CloseHandle(event);
}

void mainCRTStartup(void) {
    DWORD session;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &session));
    if (!session) {
        SERVICE_TABLE_ENTRYW entries[] = {{name, worker}, {NULL, NULL}};
        CHECK(StartServiceCtrlDispatcherW(entries));
        ExitProcess(0);
    }
    const WCHAR* cmd = GetCommandLineW();
    BOOL restart = cmd[lstrlenW(cmd) - 1] == 'R';
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    CHECK(scm);
    SC_HANDLE service;
    DWORD access = SERVICE_START | SERVICE_QUERY_STATUS;
    if (restart) {
        service = OpenServiceW(scm, name, access);
    } else {
        static WCHAR path[1024] = L"\"";
        DWORD n = GetModuleFileNameW(NULL, path + 1, 1022);
        CHECK(n && n < 1022);
        path[n + 1] = '"';
        service = CreateServiceW(scm, name, NULL, access | SERVICE_CHANGE_CONFIG,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, path, NULL, NULL, NULL, L"NT AUTHORITY\\LocalService", NULL);
        SERVICE_SID_INFO sid = {1 /* SERVICE_SID_TYPE_UNRESTRICTED */};
        CHECK(service && ChangeServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO, &sid));
    }
    CHECK(service);
    BOOL started = StartServiceW(service, 0, NULL);
    CHECK(started || (restart && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING));
    typedef BOOL (WINAPI *WaitState)(SC_HANDLE, DWORD, DWORD, HANDLE);
    WaitState wait = (WaitState)GetProcAddress(GetModuleHandleW(L"sechost.dll"), "WaitServiceState");
    CHECK(wait && wait(service, 8 /* SERVICE_RUNNING mask */, 6000, NULL));
    CHECK(CloseServiceHandle(service) && CloseServiceHandle(scm));
    DWORD written;
    CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), started ? "started\n" : "running\n", 8, &written, NULL));
    ExitProcess(0);
}
