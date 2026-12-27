#include "http.h"

IMPORT HANDLE InternetOpenW(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE InternetConnectW(HANDLE, Wide, WORD, Wide, Wide, DWORD, DWORD, ULONG_PTR);
IMPORT HANDLE HttpOpenRequestW(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD, ULONG_PTR);
IMPORT BOOL HttpSendRequestW(HANDLE, Wide, DWORD, void*, DWORD);
IMPORT BOOL HttpQueryInfoW(HANDLE, DWORD, void*, DWORD*, DWORD*);
IMPORT BOOL InternetReadFile(HANDLE, void*, DWORD, DWORD*);
IMPORT BOOL InternetCloseHandle(HANDLE);

typedef struct InternetBuffers {
    DWORD size;
    struct InternetBuffers* next;
    Wide headers;
    DWORD header_length, header_total;
    void* buffer;
    DWORD length, total, offset_low, offset_high;
} InternetBuffers;
IMPORT BOOL HttpSendRequestExW(HANDLE, InternetBuffers*, InternetBuffers*, DWORD, ULONG_PTR);
IMPORT BOOL InternetWriteFile(HANDLE, const void*, DWORD, DWORD*);
IMPORT BOOL HttpEndRequestW(HANDLE, InternetBuffers*, DWORD, ULONG_PTR);

static void run(HANDLE connection, DWORD flags, enum Operation op) {
    // Keep alive, reload, and avoid persistent cache writes.
    HANDLE request = HttpOpenRequestW(connection, op == REDIRECT ? L"GET" : L"POST", paths[op],
                                      0, 0, 0, 0x84400000 | flags, 0);
    if (!request) fail_http("request");
    if (op == STREAM) {
        InternetBuffers input = {.size = sizeof(input), .headers = headers, .header_length = HEADER_LEN,
                                 .total = sizeof(body)};
        if (!HttpSendRequestExW(request, &input, 0, 0, 0)) fail_http("begin");
        upload(request, InternetWriteFile);
        if (!HttpEndRequestW(request, 0, 0, 0)) fail_http("end");
    } else if (op == POST) {
        if (!HttpSendRequestW(request, headers, HEADER_LEN, body, sizeof(body))) fail_http("post");
    } else if (!HttpSendRequestW(request, 0, 0, 0, 0)) fail_http("send");
    DWORD status, size = sizeof(status);
    if (!HttpQueryInfoW(request, STATUS_NUMBER, &status, &size, 0)) fail_http("status");
    read_http(request, status, InternetReadFile);
    if (!InternetCloseHandle(request)) fail_http("close request");
}

void mainCRTStartup(void) {
    HANDLE session = InternetOpenW(L"ntemu", 1, 0, 0, 0); // direct
    if (!session) fail_http("open");
    Wide host;
    DWORD flags;
    WORD port = http_port(&host, &flags);
    HANDLE connection = InternetConnectW(session, host, port, 0, 0, 3, 0, 0);
    if (!connection) fail_http("connect");
    for (enum Operation op = REDIRECT; op < END; ++op) run(connection, flags, op);
    if (!InternetCloseHandle(connection) || !InternetCloseHandle(session))
        fail_http("close");
    ExitProcess(0);
}
