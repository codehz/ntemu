#include "win.h"

#define IMPORT __declspec(dllimport)
typedef const WORD* Wide;
typedef struct {
    BOOL auto_detect;
    WORD *url, *proxy, *bypass;
} Config;
IMPORT char* GetCommandLineA(void);
IMPORT HANDLE GlobalFree(HANDLE);
IMPORT DWORD RegCreateKeyExW(HANDLE, Wide, DWORD, WORD*, DWORD, DWORD, void*, HANDLE*, DWORD*);
IMPORT DWORD RegSetValueExW(HANDLE, Wide, DWORD, DWORD, const void*, DWORD);
IMPORT DWORD RegCloseKey(HANDLE);
IMPORT BOOL WinHttpGetIEProxyConfigForCurrentUser(Config*);
IMPORT BOOL WinHttpDetectAutoProxyConfigUrl(DWORD, WORD**);
IMPORT HANDLE InternetOpenW(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE InternetConnectW(HANDLE, Wide, WORD, Wide, Wide, DWORD, DWORD, ULONG_PTR);
IMPORT HANDLE HttpOpenRequestW(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD, ULONG_PTR);
IMPORT BOOL HttpSendRequestW(HANDLE, Wide, DWORD, void*, DWORD);
IMPORT BOOL InternetReadFile(HANDLE, void*, DWORD, DWORD*);
IMPORT BOOL InternetCloseHandle(HANDLE);

IMPORT HANDLE WinHttpOpen(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE WinHttpConnect(HANDLE, Wide, WORD, DWORD);
IMPORT HANDLE WinHttpOpenRequest(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD);
IMPORT BOOL WinHttpSendRequest(HANDLE, Wide, DWORD, void*, DWORD, DWORD, ULONG_PTR);
IMPORT BOOL WinHttpReceiveResponse(HANDLE, void*);
IMPORT BOOL WinHttpReadData(HANDLE, void*, DWORD, DWORD*);
IMPORT BOOL WinHttpCloseHandle(HANDLE);

static WORD proxy[16] = L"127.0.0.1:";
static const WORD bypass[] = L"skip.test";
static const WORD pac[] = L"http://proxy.test/proxy.pac";

static BOOL equal(Wide a, Wide b) {
    if (!a) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static void configure(DWORD length) {
    HANDLE key;
    DWORD enabled = 1;
    if (RegCreateKeyExW((HANDLE)(long long)-2147483647, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                        0, 0, 0, 2, 0, &key, 0)) test_fail("create Internet Settings", 1);
    if (RegSetValueExW(key, L"ProxyServer", 0, 1, proxy, (length + 1) * sizeof(WORD)) ||
        RegSetValueExW(key, L"ProxyOverride", 0, 1, bypass, sizeof(bypass)) ||
        RegSetValueExW(key, L"AutoConfigURL", 0, 1, pac, sizeof(pac)) ||
        RegSetValueExW(key, L"ProxyEnable", 0, 4, &enabled, sizeof(enabled)) || RegCloseKey(key))
        test_fail("set Internet Settings", 1);
    // LAN profile: version, revision, flags, counted ANSI strings, unused autodetection fields.
    static BYTE profile[128];
    profile[0] = 0x46;
    profile[4] = 1;
    profile[8] = 7; // DIRECT | PROXY | AUTO_PROXY_URL
    profile[12] = (BYTE)length;
    for (DWORD i = 0; i < length; ++i) profile[16 + i] = (BYTE)proxy[i];
    DWORD offset = 16 + length;
    profile[offset] = sizeof(bypass) / sizeof(WORD) - 1;
    offset += 4;
    for (Wide p = bypass; *p; ++p) profile[offset++] = (BYTE)*p;
    profile[offset] = sizeof(pac) / sizeof(WORD) - 1;
    offset += 4;
    for (Wide p = pac; *p; ++p) profile[offset++] = (BYTE)*p;
    if (RegCreateKeyExW((HANDLE)(long long)-2147483647,
                        L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections",
                        0, 0, 0, 2, 0, &key, 0) ||
        RegSetValueExW(key, L"DefaultConnectionSettings", 0, 3, profile, offset + 32) || RegCloseKey(key))
        test_fail("set LAN profile", 1);
}

static void request(HANDLE session, BOOL http, Wide host, WORD port, char expected) {
    HANDLE connection = http ? WinHttpConnect(session, host, port, 0)
                             : InternetConnectW(session, host, port, 0, 0, 3, 0, 0);
    if (!connection) test_fail("connect", 2);
    HANDLE req = http ? WinHttpOpenRequest(connection, L"GET", L"/winhttp", 0, 0, 0, 0)
                      : HttpOpenRequestW(connection, L"GET", L"/wininet", 0, 0, 0, 0x84000000, 0);
    if (!req) test_fail("open request", 2);
    char byte;
    DWORD count;
    if (http) {
        if (!WinHttpSendRequest(req, 0, 0, 0, 0, 0, 0) || !WinHttpReceiveResponse(req, 0) ||
            !WinHttpReadData(req, &byte, 1, &count)) test_fail("WinHTTP GET", 3);
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(connection);
    } else {
        if (!HttpSendRequestW(req, 0, 0, 0, 0) || !InternetReadFile(req, &byte, 1, &count))
            test_fail("WinINet GET", 3);
        InternetCloseHandle(req);
        InternetCloseHandle(connection);
    }
    if (count != 1 || byte != expected) test_fail(http ? "WinHTTP route" : "WinINet route", 4);
}

void mainCRTStartup(void) {
    char* arg = GetCommandLineA();
    for (char* p = arg; *p; ++p) if (*p == ' ') arg = p + 1;
    DWORD n = 10, port = 0;
    BOOL setup = *arg == 's';
    if (setup) ++arg;
    while (*arg >= '0' && *arg <= '9' && n < 15) proxy[n++] = *arg++;
    if (n == 10 || *arg++ != ':') test_fail("proxy port", 1);
    while (*arg >= '0' && *arg <= '9' && port <= 65535) port = port * 10 + *arg++ - '0';
    if (*arg || !port || port > 65535) test_fail("origin port", 1);
    if (setup) {
        configure(n);
        ExitProcess(0);
    }
    Config config;
    if (!WinHttpGetIEProxyConfigForCurrentUser(&config)) test_fail("get IE config", 1);
    if (!equal(config.proxy, proxy)) test_fail("IE proxy", 1);
    if (!equal(config.bypass, bypass)) test_fail("IE bypass", 1);
    if (!equal(config.url, pac)) test_fail("IE PAC URL", 1);
    // Static routing only. PRECONFIG and automatic PAC evaluation require WinHttpAutoProxySvc.
    for (BOOL http = 0; http <= 1; ++http) {
        HANDLE session = http ? WinHttpOpen(L"settings", 3, config.proxy, config.bypass, 0)
                              : InternetOpenW(L"settings", 3, config.proxy, config.bypass, 0);
        if (!session) test_fail(http ? "open WinHTTP" : "open WinINet", 2);
        request(session, http, L"proxy.test", (WORD)port, 'P');
        request(session, http, bypass, (WORD)port, 'D');
        if (http) WinHttpCloseHandle(session);
        else InternetCloseHandle(session);
    }
    GlobalFree(config.proxy);
    GlobalFree(config.bypass);
    GlobalFree(config.url);
    WORD* url = 0;
    if (!WinHttpDetectAutoProxyConfigUrl(2, &url)) test_fail("DNS WPAD detection", 5);
    if (!equal(url, L"http://wpad/wpad.dat")) test_fail("unexpected WPAD URL", 5);
    GlobalFree(url);
    ExitProcess(0);
}
