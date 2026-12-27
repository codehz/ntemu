#include "http.h"

IMPORT HANDLE WinHttpOpen(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE WinHttpConnect(HANDLE, Wide, WORD, DWORD);
IMPORT HANDLE WinHttpOpenRequest(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD);
IMPORT BOOL WinHttpSendRequest(HANDLE, Wide, DWORD, void*, DWORD, DWORD, ULONG_PTR);
IMPORT BOOL WinHttpReceiveResponse(HANDLE, void*);
IMPORT BOOL WinHttpQueryHeaders(HANDLE, DWORD, Wide, void*, DWORD*, DWORD*);
IMPORT BOOL WinHttpReadData(HANDLE, void*, DWORD, DWORD*);
IMPORT BOOL WinHttpCloseHandle(HANDLE);
IMPORT BOOL WinHttpWriteData(HANDLE, const void*, DWORD, DWORD*);

static void run(HANDLE connection, DWORD flags, enum Operation op) {
    HANDLE request = WinHttpOpenRequest(connection, op == REDIRECT ? L"GET" : L"POST", paths[op], 0, 0, 0, flags);
    if (!request) fail_http("request");
    BOOL sent = op == REDIRECT ? WinHttpSendRequest(request, 0, 0, 0, 0, 0, 0) :
        WinHttpSendRequest(request, headers, HEADER_LEN, op == POST ? body : 0,
                           op == POST ? sizeof(body) : 0, sizeof(body), 0);
    if (!sent) fail_http("send");
    if (op == STREAM) upload(request, WinHttpWriteData);
    if (!WinHttpReceiveResponse(request, 0)) fail_http("receive");
    DWORD status, size = sizeof(status);
    if (!WinHttpQueryHeaders(request, STATUS_NUMBER, 0, &status, &size, 0)) fail_http("status");
    read_http(request, status, WinHttpReadData);
    if (!WinHttpCloseHandle(request)) fail_http("close request");
}

void mainCRTStartup(void) {
    HANDLE session = WinHttpOpen(L"ntemu", 1, 0, 0, 0); // direct
    if (!session) fail_http("open");
    Wide host;
    DWORD flags;
    WORD port = http_port(&host, &flags);
    HANDLE connection = WinHttpConnect(session, host, port, 0);
    if (!connection) fail_http("connect");
    for (enum Operation op = REDIRECT; op < END; ++op) run(connection, flags, op);
    if (!WinHttpCloseHandle(connection) || !WinHttpCloseHandle(session))
        fail_http("close");
    ExitProcess(0);
}
