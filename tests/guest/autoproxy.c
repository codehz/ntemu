#include "win.h"
#define IMPORT __declspec(dllimport)
typedef const WORD* Wide;
typedef struct { DWORD flags, detect; Wide url; void* reserved; DWORD reserved2; BOOL logon; } Options;
typedef struct { DWORD type; WORD *proxy, *bypass; } Proxy;
IMPORT HANDLE WinHttpOpen(Wide, DWORD, Wide, Wide, DWORD);
IMPORT BOOL WinHttpGetProxyForUrl(HANDLE, Wide, Options*, Proxy*);
IMPORT BOOL WinHttpCloseHandle(HANDLE);
IMPORT void* GlobalFree(void*);
IMPORT DWORD GetLastError(void);
IMPORT char* GetCommandLineA(void);

static void error(void) {
    DWORD code = GetLastError();
    char text[] = "error 00000000\n";
    for (int i = 0; i < 8; ++i) text[13-i] = "0123456789abcdef"[(code >> (4*i)) & 15];
    test_fail(text, 1);
}

void mainCRTStartup(void) {
    char* arg = GetCommandLineA();
    char* last = arg;
    while (*arg) if (*arg++ == ' ') last = arg;
    WORD pac[128] = {0};
    for (int i = 0; last[i]; ++i) {
        if (i >= 127) test_fail("url", 2);
        pac[i] = last[i];
    }
    HANDLE session = WinHttpOpen(L"ntemu", 1, 0, 0, 0);
    if (!session) error();
    Options options = {.flags = 2, .url = pac}; // WINHTTP_AUTOPROXY_CONFIG_URL
    Wide urls[] = {L"http://app.test/resource", L"http://direct.test/resource"};
    for (int i = 0; i < 2; ++i) {
        Proxy result = {0};
        if (!WinHttpGetProxyForUrl(session, urls[i], &options, &result)) error();
        if (result.type == 1) test_out("DIRECT");
        else if (result.type == 3 && result.proxy) {
            for (Wide p = result.proxy; *p; ++p) {
                char ch[] = {(char)*p, 0};
                test_out(ch);
            }
        } else test_fail("unexpected proxy type", 2);
        test_out("\n");
        GlobalFree(result.proxy);
        GlobalFree(result.bypass);
    }
    WinHttpCloseHandle(session);
    ExitProcess(0);
}
