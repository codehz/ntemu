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

__declspec(dllimport) BYTE __stdcall GetUserNameExW(DWORD, WORD*, DWORD*);

static int named(const WORD* a, const WORD* b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        ++a; ++b;
    }
    return *a == *b;
}

void mainCRTStartup(void) {
    DWORD packages = 0;
    Package* list = 0;
    CHECK(!EnumerateSecurityPackagesW(&packages, &list));
    int schannel = 0, digest = 0;
    for (DWORD i = 0; i < packages; ++i) {
        CHECK(!named(list[i].name, L"ntemu"));
        if (named(list[i].name, L"Schannel")) {
            CHECK(list[i].rpc == 14 && list[i].max_token);
            ++schannel;
        }
        if (named(list[i].name, L"WDigest")) {
            CHECK(list[i].rpc == 21 && list[i].max_token);
            ++digest;
        }
    }
    CHECK(schannel == 1);
    CHECK(digest == 1);
    CHECK(!FreeContextBuffer(list));

    CHECK(!GetModuleHandleA("lsasrv.dll") && !GetModuleHandleA("sspisrv.dll"));
    WORD name[64];
    DWORD size = sizeof(name) / sizeof(*name);
    CHECK(GetUserNameExW(2, name, &size));
    CHECK(named(name, L"NTEMU\\Administrator"));
    WORD username[64];
    CHECK(GetEnvironmentVariableW(L"USERNAME", username, sizeof(username) / sizeof(*username)));
    CHECK(named(username, L"Administrator"));
    WORD domain[64];
    CHECK(GetEnvironmentVariableW(L"USERDOMAIN", domain, sizeof(domain) / sizeof(*domain)));
    CHECK(named(domain, L"NTEMU"));
    // LSASS needs a populated logon session to authorize policy notifications.
    void* secur32 = GetModuleHandleA("secur32.dll");
    DWORD (*subscribe)(DWORD, HANDLE) = GetProcAddress(secur32, "LsaRegisterPolicyChangeNotification");
    DWORD (*unsubscribe)(DWORD, HANDLE) = GetProcAddress(secur32, "LsaUnregisterPolicyChangeNotification");
    CHECK(subscribe && unsubscribe);
    HANDLE event = CreateEventA(0, 0, 0, 0);
    CHECK(event);
    CHECK(!subscribe(4, event)); // PolicyNotifyDnsDomainInformation
    CHECK(!unsubscribe(4, event));
    CHECK(CloseHandle(event));
    test_out("lsa packages and logon status ok\n");
    ExitProcess(0);
}
