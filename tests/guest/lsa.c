#include "win.h"
#define CHECK(x) do { if (!(x)) test_fail("lsa: " #x "\n", __LINE__); } while (0)
#define API __declspec(dllimport) DWORD __stdcall

typedef struct {
    DWORD capabilities;
    WORD version, rpc;
    DWORD max_token;
    const WORD *name, *comment;
} Package;
API EnumerateSecurityPackagesW(DWORD*, Package**);
API FreeContextBuffer(void*);
API GetLastError(void);
__declspec(dllimport) BYTE __stdcall GetUserNameExW(DWORD, WORD*, DWORD*);

static int named(const WORD* a, const WORD* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

void mainCRTStartup(void) {
    DWORD packages = 0;
    Package* list = 0;
    CHECK(!EnumerateSecurityPackagesW(&packages, &list));
    int schannel = 0;
    for (DWORD i = 0; i < packages; ++i) {
        CHECK(!named(list[i].name, L"ntemu"));
        if (named(list[i].name, L"Schannel")) {
            CHECK(list[i].rpc == 14 && list[i].max_token);
            ++schannel;
        }
    }
    CHECK(schannel == 1);
    CHECK(!FreeContextBuffer(list));

    CHECK(!GetModuleHandleA("lsasrv.dll") && !GetModuleHandleA("sspisrv.dll"));
    // The emulator's desktop token has no interactive logon registered in
    // LSASS. Both formats must report ERROR_NO_SUCH_LOGON_SESSION rather
    // than fabricate an account name or claim a valid logon.
    WORD name[32];
    for (DWORD format = 2; format <= 3; ++format) {
        DWORD count = sizeof(name) / sizeof(*name);
        CHECK(!GetUserNameExW(format, name, &count));
        CHECK(GetLastError() == 1312);
    }
    test_out("lsa packages and logon status ok\n");
    ExitProcess(0);
}
