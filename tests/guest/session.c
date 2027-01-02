#include <windows.h>
#include <userenv.h>
#include <wtsapi32.h>

static WCHAR service[] = L"NtemuSessionQuery";
static SERVICE_STATUS_HANDLE registration;
static SERVICE_STATUS state = {.dwServiceType = SERVICE_WIN32_OWN_PROCESS};

static void control(DWORD code) {
    if (code == SERVICE_CONTROL_INTERROGATE) SetServiceStatus(registration, &state);
}

static void check(BOOL ok, DWORD line) {
    if (ok) return;
    DWORD error = GetLastError();
    if (registration) {
        state.dwCurrentState = SERVICE_STOPPED;
        state.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        state.dwServiceSpecificExitCode = (line << 16) | error;
        SetServiceStatus(registration, &state);
    }
    ExitProcess((line << 16) | error);
}
#define CHECK(c) check(!!(c), __LINE__)

static void inspect(DWORD argc, WCHAR** argv) {
    registration = RegisterServiceCtrlHandlerW(service, control);
    CHECK(registration && argc == 2);
    state.dwCurrentState = SERVICE_RUNNING;
    CHECK(SetServiceStatus(registration, &state));
    DWORD current = WTSGetActiveConsoleSessionId(), count;
    WTS_SESSION_INFOW *sessions;
    CHECK(WTSEnumerateSessionsW(NULL, 0, 1, &sessions, &count));
    BOOL services = FALSE, console = FALSE;
    for (DWORD i = 0; i < count; ++i) {
        WTS_SESSION_INFOW *s = &sessions[i];
        if (!s->SessionId) services = !lstrcmpiW(s->pWinStationName, L"Services");
        if (s->SessionId == current) {
            CHECK(!lstrcmpiW(s->pWinStationName, L"Console"));
            CHECK(s->State == WTSActive);
            console = TRUE;
        }
    }
    WTSFreeMemory(sessions);
    CHECK(services && console);
    WCHAR *name;
    DWORD size;
    CHECK(WTSQuerySessionInformationW(NULL, current, WTSUserName, &name, &size));
    CHECK(*name && !lstrcmpiW(argv[1], name));
    WTSFreeMemory(name);
    CHECK(!WTSQuerySessionInformationW(NULL, current + 1000, WTSUserName, &name, &size));

    // A SYSTEM service can take a second reference to the console profile.
    // Its key must belong to the interactive user, not systemprofile.
    HANDLE token;
    CHECK(WTSQueryUserToken(current, &token));
    PROFILEINFOW profile = {.dwSize = sizeof(profile), .dwFlags = 1 /* PI_NOUI */, .lpUserName = argv[1]};
    CHECK(LoadUserProfileW(token, &profile));
    HKEY software;
    CHECK(RegOpenKeyExW(profile.hProfile, L"Software", 0, KEY_READ, &software) == ERROR_SUCCESS);
    CHECK(RegCloseKey(software) == ERROR_SUCCESS);
    CHECK(UnloadUserProfile(token, profile.hProfile));
    CHECK(CloseHandle(token));
    state.dwCurrentState = SERVICE_STOPPED;
    CHECK(SetServiceStatus(registration, &state));
}

void mainCRTStartup(void) {
    DWORD current;
    CHECK(ProcessIdToSessionId(GetCurrentProcessId(), &current));
    if (!current) {
        SERVICE_TABLE_ENTRYW table[] = {{service, inspect}, {NULL, NULL}};
        CHECK(StartServiceCtrlDispatcherW(table));
        ExitProcess(0);
    }
    WCHAR user[256];
    static WCHAR path[1024] = L"\"";
    CHECK(current == WTSGetActiveConsoleSessionId());
    DWORD size = 256;
    CHECK(GetUserNameW(user, &size));
    DWORD n = GetModuleFileNameW(NULL, path + 1, 1022);
    CHECK(n && n < 1022);
    path[n + 1] = '"';
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    CHECK(manager);
    SC_HANDLE worker = CreateServiceW(manager, service, NULL, DELETE | SERVICE_QUERY_STATUS | SERVICE_START,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, path, NULL, NULL, NULL, NULL, NULL);
    CHECK(worker);
    const WCHAR* args[] = {user};
    CHECK(StartServiceW(worker, 1, args));
    CHECK(DeleteService(worker));
    SERVICE_STATUS status;
    for (int i = 0; i < 500; ++i) {
        CHECK(QueryServiceStatus(worker, &status));
        if (status.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(10);
    }
    CHECK(CloseServiceHandle(worker) && CloseServiceHandle(manager));
    if (status.dwServiceSpecificExitCode) {
        char message[64];
        int length = wsprintfA(message, "session failure line %u error %u\n",
            status.dwServiceSpecificExitCode >> 16, status.dwServiceSpecificExitCode & 0xffff);
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, length, &size, NULL);
        ExitProcess(1);
    }
    CHECK(status.dwCurrentState == SERVICE_STOPPED && !status.dwWin32ExitCode);
    CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "session ok\n", 11, &size, NULL));
    ExitProcess(0);
}
