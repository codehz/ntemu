#include "http.h"

IMPORT HANDLE InternetOpenW(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE InternetConnectW(HANDLE, Wide, WORD, Wide, Wide, DWORD, DWORD, ULONG_PTR);
IMPORT HANDLE HttpOpenRequestW(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD, ULONG_PTR);
IMPORT BOOL HttpSendRequestW(HANDLE, Wide, DWORD, void*, DWORD);
IMPORT BOOL HttpQueryInfoW(HANDLE, DWORD, void*, DWORD*, DWORD*);
IMPORT BOOL InternetReadFile(HANDLE, void*, DWORD, DWORD*);
IMPORT BOOL InternetCloseHandle(HANDLE);

void mainCRTStartup(void) {
    HANDLE session = InternetOpenW(L"ntemu", 1, 0, 0, 0); // direct
    if (!session) fail_http("open");
    Wide host;
    DWORD flags;
    WORD port = http_port(&host, &flags);
    HANDLE connection = InternetConnectW(session, host, port, 0, 0, 3, 0, 0);
    if (!connection) fail_http("connect");
    // Reload without writing the response to the persistent browser cache.
    HANDLE request = HttpOpenRequestW(connection, L"GET", L"/ntemu", 0, 0, 0, 0x84000000 | flags, 0);
    if (!request) fail_http("request");
    if (!HttpSendRequestW(request, 0, 0, 0, 0)) fail_http("send");
    DWORD status, size = sizeof(status);
    if (!HttpQueryInfoW(request, STATUS_NUMBER, &status, &size, 0)) fail_http("status");
    read_http(request, status, InternetReadFile);
    if (!InternetCloseHandle(request) || !InternetCloseHandle(connection) || !InternetCloseHandle(session))
        fail_http("close");
    ExitProcess(0);
}
