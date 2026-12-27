#include "win.h"

#define IMPORT __declspec(dllimport)
#define STATUS_NUMBER (19 | 0x20000000) // HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER
typedef const WORD* Wide;
IMPORT DWORD GetLastError(void);
IMPORT char* GetCommandLineA(void);

static WORD http_port(Wide* host, DWORD* flags) {
    char* arg = GetCommandLineA();
    char* port = arg;
    while (*arg) if (*arg++ == ' ') port = arg;
    *host = L"localhost";
    *flags = 0;
    if (*port == 's' || *port == 'i') {
        if (*port++ == 'i') *host = L"127.0.0.1";
        *flags = 0x00800000; // WINHTTP_FLAG_SECURE / INTERNET_FLAG_SECURE
    }
    DWORD value = 0;
    while (*port >= '0' && *port <= '9') value = value * 10 + *port++ - '0';
    if (*port || !value || value > 65535) test_fail("invalid port", 1);
    return (WORD)value;
}

static void fail_http(const char* stage) {
    DWORD error = GetLastError();
    char hex[] = " 0x00000000\n";
    for (int i = 0; i < 8; ++i) hex[10-i] = "0123456789abcdef"[(error >> (4*i)) & 15];
    test_out(stage);
    test_fail(hex, 1);
}

static void read_http(HANDLE request, DWORD status, BOOL (*read_data)(HANDLE, void*, DWORD, DWORD*)) {
    if (status != 200) test_fail("unexpected status", 2);
    for (;;) {
        char data[5];
        DWORD count, written;
        if (!read_data(request, data, sizeof(data), &count)) fail_http("read");
        if (!count) return;
        if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), data, count, &written, 0) || written != count)
            fail_http("stdout");
    }
}
