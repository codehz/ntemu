// A write-restricted primary token must survive an actual process launch.
#include "win.h"
#define API __declspec(dllimport)
#define CHECK(x) do { if (!(x)) test_fail("restricted_process: " #x "\n", __LINE__); } while (0)
API BOOL OpenProcessToken(HANDLE, DWORD, HANDLE*);
API BOOL GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);
API BOOL CreateRestrictedToken(HANDLE, DWORD, DWORD, void*, DWORD, void*, DWORD, void*, HANDLE*);
API BOOL CreateProcessAsUserW(HANDLE, WORD*, WORD*, void*, void*, BOOL, DWORD, void*, WORD*,
                              struct STARTUPINFOA*, struct PROCESS_INFORMATION*);
API DWORD GetModuleFileNameW(HANDLE, WORD*, DWORD);
API DWORD GetLastError(void);
API DWORD RegOpenKeyExW(HANDLE, WORD*, DWORD, DWORD, HANDLE*);
API DWORD RegCloseKey(HANDLE);

static const char path[] = "C:\\Temp\\restricted-process.txt";
static HANDLE open_file(DWORD access, DWORD disposition) {
    return CreateFileA(path, access, 7, 0, disposition, 0, 0);
}

void mainCRTStartup(void) {
    WORD marker[2];
    HANDLE primary, key;
    HANDLE hkcu = (HANDLE)(ULONG_PTR)-2147483647;
    DWORD filtered = 0, len;
    CHECK(OpenProcessToken(GetCurrentProcess(), 0xb, &primary));
    CHECK(GetTokenInformation(primary, 21, &filtered, sizeof(filtered), &len));
    if (GetEnvironmentVariableW(L"NTEMU_RESTRICTED_CHILD", marker, 2)) {
        CHECK(filtered == 1);
        ULONG_PTR list[8];
        CHECK(GetTokenInformation(primary, 11, list, sizeof(list), &len) && *(DWORD*)list == 1);
        HANDLE read = open_file(0x80000000, 3);
        CHECK(read != INVALID_HANDLE_VALUE && CloseHandle(read));
        CHECK(open_file(0x40000000, 3) == INVALID_HANDLE_VALUE && GetLastError() == 5);
        CHECK(!RegOpenKeyExW(hkcu, L"Software", 0, 1, &key));
        CHECK(!RegCloseKey(key));
        CHECK(RegOpenKeyExW(hkcu, L"Software", 0, 2, &key) == 5);
        ExitProcess(42);
    }
    CHECK(!filtered);
    HANDLE file = open_file(0x40000000, 2);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    CHECK(!RegOpenKeyExW(hkcu, L"Software", 0, 2, &key));
    CHECK(!RegCloseKey(key));
    DWORD restricted_sid[] = {0x101, 0x05000000, 12};
    struct { DWORD* sid; DWORD attributes; } restriction = {restricted_sid, 0};
    HANDLE token;
    CHECK(CreateRestrictedToken(primary, 8, 0, 0, 0, 0, 1, &restriction, &token));
    CHECK(SetEnvironmentVariableW(L"NTEMU_RESTRICTED_CHILD", L"1"));
    WORD image[600];
    DWORD size = GetModuleFileNameW(0, image, 600);
    CHECK(size && size < 600);
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    CHECK(CreateProcessAsUserW(token, image, 0, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(CloseHandle(token) && CloseHandle(primary));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 42);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
    CHECK(DeleteFileA(path));
    test_out("restricted_process ok\n");
    ExitProcess(0);
}
