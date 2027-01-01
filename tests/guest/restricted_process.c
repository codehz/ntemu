// A write-restricted primary token must survive an actual process launch.
#include "win.h"
#define API __declspec(dllimport)
#define CHECK(x) do { if (!(x)) test_fail("restricted_process: " #x "\n", __LINE__); } while (0)
API BOOL OpenProcessToken(HANDLE, DWORD, HANDLE*);
API BOOL GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);
API BOOL SetTokenInformation(HANDLE, DWORD, void*, DWORD);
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

static void launch(HANDLE token, WORD* mode) {
    CHECK(SetEnvironmentVariableW(L"NTEMU_RESTRICTED_CHILD", mode));
    WORD image[600];
    DWORD size = GetModuleFileNameW(0, image, 600);
    CHECK(size && size < 600);
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    CHECK(CreateProcessAsUserW(token, image, 0, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 42);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
    CHECK(CloseHandle(token));
}

void mainCRTStartup(void) {
    WORD marker[2];
    HANDLE primary, key;
    HANDLE hkcu = (HANDLE)(ULONG_PTR)-2147483647;
    DWORD filtered = 0, len;
    CHECK(OpenProcessToken(GetCurrentProcess(), 0x8b, &primary));
    CHECK(GetTokenInformation(primary, 21, &filtered, sizeof(filtered), &len));
    if (GetEnvironmentVariableW(L"NTEMU_RESTRICTED_CHILD", marker, 2)) {
        CHECK(filtered == 1);
        ULONG_PTR list[8];
        BOOL low = marker[0] == '2';
        CHECK(GetTokenInformation(primary, 11, list, sizeof(list), &len) && *(DWORD*)list == (DWORD)!low);
        if (low) {
            CHECK(GetTokenInformation(primary, 25, list, sizeof(list), &len));
            CHECK(((DWORD*)list[0])[2] == 0x1000);
        }
        CHECK(GetTokenInformation(primary, 6, list, sizeof(list), &len));
        DWORD* dacl = (DWORD*)list[0];
        CHECK(dacl && dacl[0] == 0x001c0002 && dacl[1] == 1 && dacl[3] == 1);
        HANDLE event = CreateEventA(0, 0, 0, "RestrictedDefaultDacl");
        CHECK(event);
        HANDLE query = OpenEventA(1, 0, "RestrictedDefaultDacl");
        CHECK(query && CloseHandle(query));
        CHECK(!OpenEventA(0x100000, 0, "RestrictedDefaultDacl") && GetLastError() == 5);
        CHECK(CloseHandle(event));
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
    // Grant World EVENT_QUERY_STATE only. SYNCHRONIZE is a read-like right:
    // its denial on reopen must come from the ACL, not WRITE_RESTRICTED.
    DWORD acl[] = {0x001c0002, 1, 0x00140000, 1, 0x101, 0x01000000, 0};
    DWORD* dacl = acl;
    CHECK(SetTokenInformation(token, 6, &dacl, sizeof(dacl)));
    acl[1] = 2; // malformed and the original buffer must no longer be live
    CHECK(!SetTokenInformation(token, 6, &dacl, sizeof(dacl)) && GetLastError() == 1336);
    launch(token, L"1");
    // No restricting SIDs: only the integrity label can deny writes.
    CHECK(CreateRestrictedToken(primary, 1, 0, 0, 0, 0, 0, 0, &token));
    DWORD low_sid[] = {0x101, 0x10000000, 0x1000};
    struct { DWORD* sid; DWORD attributes; } label = {low_sid, 0x20};
    CHECK(SetTokenInformation(token, 25, &label, sizeof(label)));
    low_sid[2] = 0x2000;
    CHECK(!SetTokenInformation(token, 25, &label, sizeof(label)) && GetLastError() == 5);
    acl[1] = 1;
    CHECK(SetTokenInformation(token, 6, &dacl, sizeof(dacl)));
    launch(token, L"2");
    CHECK(CloseHandle(primary));
    CHECK(DeleteFileA(path));
    test_out("restricted_process ok\n");
    ExitProcess(0);
}
