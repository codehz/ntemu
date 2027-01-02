#include "win.h"

typedef struct { WORD *name, *full_name, *comment; DWORD flags; DWORD* sid; } UserInfo;
__declspec(dllimport) DWORD NetUserGetInfo(const WORD*, const WORD*, DWORD, UserInfo**);
__declspec(dllimport) DWORD NetApiBufferFree(void*);
__declspec(dllimport) DWORD OpenProcessToken(HANDLE, DWORD, HANDLE*);
__declspec(dllimport) DWORD GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);

__declspec(dllimport) BYTE __stdcall GetUserNameExW(DWORD, WORD*, DWORD*);

static void check_name(const WORD* actual, const WORD* expected) {
    while (*expected && *actual == *expected) { ++actual; ++expected; }
    if (*actual || *expected) test_fail("incorrect desktop identity\n", 5);
}

void mainCRTStartup(void) {
    UserInfo* user = 0;
    if (NetUserGetInfo(0, L"Administrator", 23, &user)) test_fail("SAM lookup failed\n", 1);
    DWORD* sid = user->sid;
    if (!sid || sid[0] != 0x501 || sid[1] != 0x05000000 || sid[2] != 21 || sid[6] != 500)
        test_fail("unexpected account\n", 2);
    DWORD flags = user->flags;
    if (flags & 2) test_fail("Administrator is disabled\n", 3);
    HANDLE token;
    DWORD length;
    struct { DWORD* sid; DWORD flags; DWORD storage[16]; } info;
    ULONG_PTR stats[7];
    if (!OpenProcessToken(GetCurrentProcess(), 8, &token) ||
        !GetTokenInformation(token, 1, &info, sizeof(info), &length) ||
        !GetTokenInformation(token, 10, stats, sizeof(stats), &length) ||
        stats[1] <= 0x1000 || !CloseHandle(token)) test_fail("no issued primary token\n", 6);
    for (int i = 0; i < 7; ++i) if (info.sid[i] != sid[i]) test_fail("token not bound to SAM\n", 7);
    if (NetApiBufferFree(user)) test_fail("buffer release\n", 3);
    WORD name[64];
    DWORD size = 64;
    if (!GetUserNameExW(2, name, &size)) test_fail("LSA name lookup failed\n", 8);
    check_name(name, L"NTEMU\\Administrator");
    if (!GetEnvironmentVariableW(L"USERNAME", name, 64)) test_fail("no username\n", 9);
    check_name(name, L"Administrator");
    if (!GetEnvironmentVariableW(L"USERPROFILE", name, 64)) test_fail("no profile\n", 10);
    check_name(name, L"C:\\Users\\Administrator");
    if (!GetEnvironmentVariableW(L"APPDATA", name, 64)) test_fail("no roaming directory\n", 11);
    check_name(name, L"C:\\Users\\Administrator\\AppData\\Roaming");
    if (!GetEnvironmentVariableW(L"ProgramFiles", name, 64)) test_fail("no program files directory\n", 12);
    check_name(name, L"C:\\Program Files");
    test_out("enabled\n");
    ExitProcess(0);
}
