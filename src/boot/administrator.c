// Runs only in a new, unpublished instance. Account policy belongs to the
// Windows SAM service. Do not create an account, set a password or log on.
typedef unsigned int DWORD;
typedef unsigned short WCHAR;
typedef struct {
    WCHAR *name, *full_name, *comment;
    DWORD flags;
    DWORD *sid;
} UserInfo23;
#define API __declspec(dllimport) DWORD
API NetUserGetInfo(const WCHAR*, const WCHAR*, DWORD, UserInfo23**);
// Not exported by all build-time import archives.
typedef DWORD (*SetInfo)(const WCHAR*, const WCHAR*, DWORD, DWORD*, DWORD*);
__declspec(dllimport) void* GetModuleHandleW(const WCHAR*);
__declspec(dllimport) void* GetProcAddress(void*, const char*);
API NetApiBufferFree(void*);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(DWORD);

enum { ACCOUNT_DISABLED = 2 };
static const WCHAR account[] = L"Administrator";

static DWORD query_flags(void) {
    UserInfo23* user = 0;
    if (NetUserGetInfo(0, account, 23, &user)) ExitProcess(1);
    // Domain-relative S-1-5-21-X-Y-Z-500, not a namesake account.
    const DWORD* sid = user->sid;
    if (!sid || sid[0] != 0x501 || sid[1] != 0x05000000 || sid[2] != 21 || sid[6] != 500)
        ExitProcess(2);
    DWORD flags = user->flags;
    NetApiBufferFree(user);
    return flags;
}

void mainCRTStartup(void) {
    DWORD flags = query_flags();
    if (flags & ACCOUNT_DISABLED) {
        DWORD field = 0;
        flags &= ~ACCOUNT_DISABLED;
        SetInfo set = (SetInfo)GetProcAddress(GetModuleHandleW(L"netapi32.dll"), "NetUserSetInfo");
        if (!set || set(0, account, 1008, &flags, &field)) ExitProcess(3);
        if (query_flags() != flags) ExitProcess(4);
    }
    ExitProcess(0);
}
