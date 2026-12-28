#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("desktop: " #x "\n", __LINE__); } while (0)
#define WINSTA_ALL_ACCESS 0x37fu
#define DESKTOP_ALL_ACCESS 0x1ffu
#define UOI_NAME 2
#define UOI_TYPE 3
#define ERROR_INVALID_HANDLE 6
#define ERROR_INSUFFICIENT_BUFFER 122

typedef BOOL (__stdcall *EnumName)(WORD*, ULONG_PTR);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) const WORD* GetCommandLineW(void);
__declspec(dllimport) HANDLE GetProcessWindowStation(void);
__declspec(dllimport) HANDLE GetThreadDesktop(DWORD);
__declspec(dllimport) BOOL GetUserObjectInformationW(HANDLE, int, void*, DWORD, DWORD*);
__declspec(dllimport) HANDLE CreateWindowStationW(const WORD*, DWORD, DWORD, void*);
__declspec(dllimport) HANDLE OpenWindowStationW(const WORD*, BOOL, DWORD);
__declspec(dllimport) BOOL SetProcessWindowStation(HANDLE);
__declspec(dllimport) BOOL EnumWindowStationsW(EnumName, ULONG_PTR);
__declspec(dllimport) BOOL CloseWindowStation(HANDLE);
__declspec(dllimport) HANDLE CreateDesktopW(const WORD*, const WORD*, void*, DWORD, DWORD, void*);
__declspec(dllimport) HANDLE OpenDesktopW(const WORD*, DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL SetThreadDesktop(HANDLE);
__declspec(dllimport) BOOL EnumDesktopsW(HANDLE, EnumName, ULONG_PTR);
__declspec(dllimport) BOOL CloseDesktop(HANDLE);

static const WORD station[] = L"NtEmuStation", desktop[] = L"NtEmuDesk";

static BOOL equal(const WORD* a, const WORD* b) {
    while (*a && *a == *b) ++a, ++b;
    return *a == *b;
}

static void check_info(HANDLE object, int index, const WORD* expected) {
    WORD value[64];
    DWORD needed = 0, count = 1;
    while (expected[count - 1]) ++count;
    CHECK(!GetUserObjectInformationW(object, index, 0, 0, &needed));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(needed == count * sizeof(WORD) && needed <= sizeof(value));
    value[count - 1] = 1;
    CHECK(GetUserObjectInformationW(object, index, value, needed, &needed));
    CHECK(!value[count - 1] && equal(value, expected));
}

static void check_current(const WORD* winsta, const WORD* desk) {
    HANDLE ws = GetProcessWindowStation(), hd = GetThreadDesktop(GetCurrentThreadId());
    CHECK(ws && hd);
    check_info(ws, UOI_TYPE, L"WindowStation");
    check_info(ws, UOI_NAME, winsta);
    check_info(hd, UOI_TYPE, L"Desktop");
    check_info(hd, UOI_NAME, desk);
}

struct Search {
    const WORD* name;
    unsigned matches;
};

static BOOL __stdcall visit(WORD* name, ULONG_PTR param) {
    struct Search* search = (struct Search*)param;
    if (equal(name, search->name)) ++search->matches;
    return 1;
}

static void check_child(void) {
    char path[600], cmd[] = "desktop.exe child", target[] = "NtEmuStation\\NtEmuDesk";
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    DWORD len = GetModuleFileNameA(0, path, sizeof(path)), code;
    CHECK(len && len < sizeof(path));
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    si.lpDesktop = target;
    CHECK(CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
}

void mainCRTStartup(void) {
    if (equal(GetCommandLineW(), L"desktop.exe child")) {
        check_current(station, desktop);
        ExitProcess(0);
    }

    check_current(L"WinSta0", L"Default");
    HANDLE original_ws = GetProcessWindowStation();
    HANDLE original_hd = GetThreadDesktop(GetCurrentThreadId());
    HANDLE ws = CreateWindowStationW(station, 0, WINSTA_ALL_ACCESS, 0);
    CHECK(ws);
    HANDLE opened_ws = OpenWindowStationW(station, 0, WINSTA_ALL_ACCESS);
    CHECK(opened_ws && opened_ws != ws);
    struct Search stations = {station, 0};
    CHECK(EnumWindowStationsW(visit, (ULONG_PTR)&stations) && stations.matches == 1);
    CHECK(SetProcessWindowStation(opened_ws));
    CHECK(GetProcessWindowStation() == opened_ws);
    CHECK(!CloseWindowStation(opened_ws));

    HANDLE hd = CreateDesktopW(desktop, 0, 0, 0, DESKTOP_ALL_ACCESS, 0);
    CHECK(hd);
    HANDLE opened_hd = OpenDesktopW(desktop, 0, 0, DESKTOP_ALL_ACCESS);
    CHECK(opened_hd && opened_hd != hd);
    CHECK(SetThreadDesktop(opened_hd));
    CHECK(GetThreadDesktop(GetCurrentThreadId()) == opened_hd);
    CHECK(!CloseDesktop(opened_hd));
    check_current(station, desktop);
    struct Search desks = {desktop, 0};
    CHECK(EnumDesktopsW(original_ws, visit, (ULONG_PTR)&desks) && !desks.matches);
    CHECK(EnumDesktopsW(ws, visit, (ULONG_PTR)&desks) && desks.matches == 1);

    // Keep the objects alive, but make implicit parent inheritance the wrong answer.
    CHECK(SetProcessWindowStation(original_ws));
    CHECK(SetThreadDesktop(original_hd));
    check_current(L"WinSta0", L"Default");
    CHECK(CloseDesktop(opened_hd));
    CHECK(!CloseDesktop(opened_hd) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(CloseWindowStation(opened_ws));
    CHECK(!CloseWindowStation(opened_ws) && GetLastError() == ERROR_INVALID_HANDLE);
    check_child();
    CHECK(CloseDesktop(hd));
    CHECK(CloseWindowStation(ws));
    test_out("desktop ok\n");
    ExitProcess(0);
}
