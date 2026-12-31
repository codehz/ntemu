#include "win.h"

typedef struct { WORD *name, *full_name, *comment; DWORD flags; DWORD* sid; } UserInfo;
__declspec(dllimport) DWORD NetUserGetInfo(const WORD*, const WORD*, DWORD, UserInfo**);
__declspec(dllimport) DWORD NetApiBufferFree(void*);
__declspec(dllimport) BYTE GetUserNameExW(DWORD, WORD*, DWORD*);
__declspec(dllimport) DWORD GetLastError(void);

void mainCRTStartup(void) {
    UserInfo* user = 0;
    if (NetUserGetInfo(0, L"Administrator", 23, &user)) test_fail("SAM lookup failed\n", 1);
    DWORD* sid = user->sid;
    if (!sid || sid[0] != 0x501 || sid[1] != 0x05000000 || sid[2] != 21 || sid[6] != 500)
        test_fail("unexpected account\n", 2);
    DWORD flags = user->flags;
    if (NetApiBufferFree(user)) test_fail("buffer release\n", 3);
    WORD name[64];
    DWORD size = 64;
    if (GetUserNameExW(2, name, &size) || GetLastError() != 1312) test_fail("unexpected desktop logon\n", 4);
    test_out((flags & 2) ? "disabled\n" : "enabled\n");
    ExitProcess(0);
}
