#include "win.h"
#define IMPORT __declspec(dllimport)
typedef const WORD* Wide;
typedef struct { DWORD flags, detect; Wide url; void* reserved; DWORD reserved2; BOOL logon; } Options;
typedef struct { DWORD type; WORD *proxy, *bypass; } Proxy;
IMPORT BOOL WinHttpGetProxyForUrl(HANDLE, Wide, Options*, Proxy*);
IMPORT DWORD GetLastError(void);
IMPORT char* GetCommandLineA(void);
IMPORT HANDLE GlobalFree(HANDLE);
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
IMPORT BOOL WinHttpQueryHeaders(HANDLE, DWORD, Wide, void*, DWORD*, DWORD*);
IMPORT BOOL WinHttpReceiveResponse(HANDLE, void*);
IMPORT BOOL WinHttpReadData(HANDLE, void*, DWORD, DWORD*);
IMPORT DWORD RegCreateKeyExW(HANDLE, Wide, DWORD, WORD*, DWORD, DWORD, void*, HANDLE*, DWORD*);
IMPORT DWORD RegSetValueExW(HANDLE, Wide, DWORD, DWORD, const void*, DWORD);
IMPORT DWORD RegCloseKey(HANDLE);
IMPORT BOOL WinHttpCloseHandle(HANDLE);

static BOOL equal(Wide a, Wide b) {
    if (!a) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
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

enum { DEFAULT_PROXY = 0, DIRECT = 1, NAMED_PROXY = 3, AUTOMATIC_PROXY = 4 };

static void routes(WORD port, BOOL configured, BOOL desktop) {
    // WinINet PRECONFIG and DIRECT share their numeric values with WinHTTP.
    for (int i = 0; i < 5; ++i) {
        BOOL http = i != 2 && i != 4;
        DWORD access = i >= 3 ? DIRECT : i == 1 ? AUTOMATIC_PROXY : DEFAULT_PROXY;
        HANDLE session = http ? WinHttpOpen(L"host", access, 0, 0, 0)
                              : InternetOpenW(L"host", access, 0, 0, 0);
        if (!session) test_fail(http ? "open WinHTTP" : "open WinINet", GetLastError());
        // DEFAULT_PROXY only understands a static WinHttpSettings profile.
        BOOL use_proxy = configured && access != DIRECT && !(desktop && i == 0);
        request(session, http, L"proxy.test", port, use_proxy ? 'P' : 'D');
        if (access != DIRECT) request(session, http, L"skip.test", port, 'D');
        if (http) WinHttpCloseHandle(session);
        else InternetCloseHandle(session);
    }
}

static void rejected(WORD port, BOOL secure) {
    HANDLE session = WinHttpOpen(L"host", DEFAULT_PROXY, 0, 0, 0);
    HANDLE connection = WinHttpConnect(session, L"proxy.test", port, 0);
    HANDLE req = WinHttpOpenRequest(connection, L"GET", L"/reject", 0, 0, 0, secure ? 0x00800000 : 0);
    if (!req) test_fail("open rejected request", 2);
    BOOL response = WinHttpSendRequest(req, 0, 0, 0, 0, 0, 0) && WinHttpReceiveResponse(req, 0);
    if (secure) {
        // WinHTTP exposes the server's rejected CONNECT as an HTTP response.
        DWORD status, size = sizeof(status);
        if (!response || !WinHttpQueryHeaders(req, 19 | 0x20000000, 0, &status, &size, 0) || status != 502)
            test_fail("expected CONNECT 502", 3);
    } else if (response || GetLastError() != 12029) test_fail("expected ERROR_WINHTTP_CANNOT_CONNECT", 4);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
}

static void decisions(BOOL socks) {
    static const struct { Wide url; BOOL direct; const char* label; } cases[] = {
        {L"http://app.test/", 0, "default"},
        {L"http://192.0.2.127/", 1, "CIDR"},
        {L"http://192.0.2.128/", 0, "outside CIDR"},
        {L"http://port.test:8080/", 1, "port"},
        {L"http://port.test:8081/", 0, "wrong port"},
        {L"http://[2001:db8::1]/", 1, "IPv6"},
        {L"http://[2001:db8::2]/", 0, "other IPv6"},
        {L"http://sub.example.test/", 1, "domain"},
        {L"http://notexample.test/", 0, "domain boundary"},
    };
    HANDLE session = WinHttpOpen(L"host", DIRECT, 0, 0, 0);
    if (!session) test_fail("open decision session", 2);
    Options options = {.flags = 1, .detect = 3}; // AUTO_DETECT, DHCP | DNS_A
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        Proxy result = {0};
        BOOL ok = WinHttpGetProxyForUrl(session, cases[i].url, &options, &result);
        if (socks) {
            if (ok || GetLastError() != 50) test_fail("expected ERROR_NOT_SUPPORTED", 5);
            break;
        }
        if (!ok || (cases[i].direct ? result.type != DIRECT || result.proxy
                                    : result.type != NAMED_PROXY || !equal(result.proxy, L"127.0.0.1:8181")))
            test_fail(cases[i].label, 6);
        GlobalFree(result.proxy);
        GlobalFree(result.bypass);
    }
    WinHttpCloseHandle(session);
}

void mainCRTStartup(void) {
    char* arg = GetCommandLineA();
    for (char* p = arg; *p; ++p) if (*p == ' ') arg = p + 1;
    char mode = *arg++;
    if (mode == 'a' || mode == 's') {
        decisions(mode == 's');
        ExitProcess(0);
    }
    DWORD port = 0;
    while (*arg >= '0' && *arg <= '9' && port <= 65535) port = port * 10 + *arg++ - '0';
    if (!port || port > 65535) test_fail("origin port", 1);
    if (mode == 'r') {
        WORD expected[23] = L"http://127.0.0.1:", value[64];
        DWORD n = 17;
        if (*arg++ != ':') test_fail("proxy port", 1);
        while (*arg && n < 22) expected[n++] = *arg++;
        if (GetEnvironmentVariableW(L"HTTP_PROXY", value, 64) != n || !equal(value, expected))
            test_fail("inherited http_proxy", 1);
        if (GetEnvironmentVariableW(L"NO_PROXY", value, 64) != 9 || !equal(value, L"skip.test"))
            test_fail("inherited no_proxy", 1);
        routes((WORD)port, 1, 0);
    } else if (mode == 'd') {
        HANDLE key;
        DWORD disabled = 0;
        if (RegCreateKeyExW((HANDLE)(long long)-2147483647,
                            L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                            0, 0, 0, 2, 0, &key, 0) ||
            RegSetValueExW(key, L"ProxyEnable", 0, 4, &disabled, sizeof(disabled)) || RegCloseKey(key))
            test_fail("disable proxy", 1);
        ExitProcess(0);
    } else if (mode == 'n' || mode == 'g') routes((WORD)port, mode == 'g', mode == 'g');
    else if (mode == 'f' || mode == 't') rejected((WORD)port, mode == 't');
    else test_fail("unknown mode", 1);
    ExitProcess(0);
}
