#include "win.h"

#define IMPORT __declspec(dllimport)
#define STATUS_NUMBER (19 | 0x20000000) // HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER
typedef const WORD* Wide;
IMPORT DWORD GetLastError(void);
IMPORT char* GetCommandLineA(void);

static char body[] = {'n', 0, 't', (char)0xff, 'e', 'm', 'u'};
static const WORD headers[] = L"X-Upload: binary\r\n";
#define HEADER_LEN (sizeof(headers) / sizeof(WORD) - 1)
static const WORD chunk_headers[] = L"X-Upload: binary\r\nTransfer-Encoding: chunked\r\n";
enum Operation { REDIRECT, POST, STREAM, CHUNKED, CANCEL, TIMEOUT, RECOVER, END };
static Wide paths[] = {L"/redirect", L"/post", L"/stream", L"/chunked", L"/cancel", L"/timeout", L"/recover"};
static WORD target[128];
static char policy;
static char auth;
static char protocol; // h: negotiated h2, f: HTTP/1.1 fallback
static WORD proxy[16] = L"127.0.0.1:";
static Wide named_proxy;
static WORD destination[128];

// Follow only the loopback test authority. A new request, not a replay of
// caller-supplied headers, is required when the authority changes.
static void follow_location(WORD port) {
    Wide p = destination;
    for (Wide prefix = L"http://127.0.0.1:"; *prefix; ++prefix)
        if (*p++ != *prefix) test_fail("unexpected redirect host", 2);
    DWORD value = 0;
    while (*p >= '0' && *p <= '9' && value <= 65535) value = value * 10 + *p++ - '0';
    if (value != port || *p != '/') test_fail("unexpected redirect authority", 2);
    paths[REDIRECT] = p;
    policy = 'n'; // do not follow a second hop
}
static const WORD origin_headers[] = L"Authorization: Test origin-only\r\n";

#define HTTP_ASYNC 0x10000000
typedef void (*HttpCallback)(HANDLE, ULONG_PTR, DWORD, void*, DWORD);
// WinHTTP reports the chain policy failure separately from the generic
// ERROR_WINHTTP_SECURE_FAILURE on send. Do not accept a transport failure.
enum { SECURE_FAILURE = 0x10000 };
static void secure_failure(HANDLE request, ULONG_PTR context, DWORD status, void* info, DWORD size) {
    if (!info || size != sizeof(DWORD)) test_fail("secure failure flags", 2);
    DWORD flags = *(DWORD*)info;
    if (flags == 0x10) test_out("CN_INVALID\n");
    else if (flags == 8) test_out("INVALID_CA\n");
    else test_fail("unexpected certificate failure", 2);
}

typedef struct { ULONG_PTR result; DWORD error; } AsyncResult;
typedef struct {
    HANDLE request, ready, closed;
    DWORD status, count, error;
    ULONG_PTR operation;
    char data[8];
} Transfer;

static BOOL async_mode;
static char failure;

static void prepare(Transfer* t) {
    t->ready = CreateEventA(0, 0, 0, 0);
    t->closed = CreateEventA(0, 0, 0, 0);
    if (!t->ready || !t->closed) test_fail("events", 2);
}

static void wait_for(HANDLE event, const char* stage) {
    if (WaitForSingleObject(event, 7000) != WAIT_OBJECT_0) test_fail(stage, 2);
}

static void finish(Transfer* t) {
    wait_for(t->closed, "closing callback");
    CloseHandle(t->ready);
    CloseHandle(t->closed);
}

static void emit(Transfer* t) {
    DWORD written;
    if (t->count > sizeof(t->data) || !WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), t->data, t->count, &written, 0)
        || written != t->count) test_fail("async output", 2);
}

static WORD http_port(Wide* host, DWORD* flags) {
    char* arg = GetCommandLineA();
    char* port = arg;
    while (*arg) if (*arg++ == ' ') port = arg;
    if (*port == 'h' || *port == 'f') protocol = *port++;
    if (*port == 'n' || *port == 'l' || *port == 'c' || *port == 'b') policy = *port++;
    if (*port == 'u' || *port == 'w') auth = *port++; // fixture credentials or rejected credentials
    if (*port == 'a') {
        async_mode = 1;
        ++port;
    }
    *host = L"localhost";
    // p<proxy port>:[s]<origin port>/<path>. Only the proxy knows the origin address.
    if (*port == 'p') {
        ++port;
        DWORD n = 10;
        while (*port >= '0' && *port <= '9' && n < 15) proxy[n++] = *port++;
        if (n == 10 || *port++ != ':') test_fail("invalid proxy", 1);
        named_proxy = proxy;
        *host = L"origin.test";
    }
    if (async_mode && (*port == 'g' || *port == 'x' || *port == 'z')) failure = *port++;
    // Async error cases: DNS, connect/TLS, receive timeout, peer reset.
    if (async_mode && (*port == 'd' || *port == 'e' || *port == 't' || *port == 'r')) {
        failure = *port++;
        if (failure == 'd') *host = L"ntemu.invalid.";
    }
    *flags = 0;
    if (*port == 's' || *port == 'i') {
        if (*port++ == 'i') *host = L"127.0.0.1";
        *flags = 0x00800000; // WINHTTP_FLAG_SECURE / INTERNET_FLAG_SECURE
    }
    DWORD value = 0;
    while (*port >= '0' && *port <= '9') value = value * 10 + *port++ - '0';
    if (*port == '/') {
        DWORD n = 0;
        while (*port && n + 1 < sizeof(target) / sizeof(*target)) target[n++] = *port++;
        paths[POST] = target;
    }
    if (*port || !value || value > 65535) test_fail("invalid port", 1);
    return (WORD)value;
}

static void report_error(const char* stage, DWORD error) {
    char hex[] = " 0x00000000\n";
    for (int i = 0; i < 8; ++i) hex[10-i] = "0123456789abcdef"[(error >> (4*i)) & 15];
    test_out(stage);
    test_fail(hex, 1);
}

static void fail_http(const char* stage) {
    report_error(stage, GetLastError());
}

typedef BOOL (*Writer)(HANDLE, const void*, DWORD, DWORD*);

// Reuse one block, changing its first bytes so skipped or repeated writes are visible.
static char block[256 * 1024];
#define BULK_SIZE (32 * sizeof(block))
static Wide bulk_path(void) {
    return failure == 'g' ? L"/bulk" : failure == 'x' ? L"/abort" : L"/stall";
}

static void bulk_upload(Transfer* t, Writer writer) {
    for (DWORD i = 0; i < sizeof(block); ++i) block[i] = (char)i;
    for (DWORD pos = 0; pos < BULK_SIZE;) {
        DWORD offset = pos % sizeof(block), written = 0;
        if (!offset) block[0] = (char)(pos / sizeof(block));
        DWORD size = sizeof(block) - offset;
        if (!writer(t, block + offset, size, &written)) fail_http("bulk write");
        if (!written || written > size) test_fail("bulk count", 2);
        pos += written;
    }
    if (failure != 'g') test_fail("expected blocked upload", 2);
}

static void write_all(HANDLE request, Writer write_data, const char* bytes, DWORD size) {
    while (size) {
        DWORD written;
        if (!write_data(request, bytes, size, &written)) fail_http("write");
        if (!written || written > size) test_fail("invalid write count", 2);
        bytes += written;
        size -= written;
    }
}

// HTTP/1.1 framing belongs to the caller. Each write may complete partially.
static void upload(HANDLE request, Writer write_data, BOOL chunked) {
    for (DWORD pos = 0; pos < sizeof(body);) {
        DWORD size = sizeof(body) - pos;
        if (size > 3) size = 3;
        if (chunked) {
            char line[] = {(char)('0' + size), '\r', '\n'};
            write_all(request, write_data, line, sizeof(line));
        }
        write_all(request, write_data, body + pos, size);
        if (chunked) write_all(request, write_data, "\r\n", 2);
        pos += size;
    }
    if (chunked) write_all(request, write_data, "0\r\n\r\n", 5);
}

static void read_http(enum Operation op, HANDLE request, DWORD status, BOOL (*read_data)(HANDLE, void*, DWORD, DWORD*)) {
    if (status != (policy == 'n' && op == POST ? 302 : 200)) test_fail("unexpected status", 2);
    if (op == CANCEL || op == TIMEOUT) {
        char byte;
        DWORD count;
        if (!read_data(request, &byte, 1, &count)) fail_http("first byte");
        if (count != 1 || byte != 'x') test_fail("missing prefix", 2);
        if (op == CANCEL) return; // Close without consuming the remaining body.
        if (read_data(request, &byte, 1, &count)) test_fail("expected timeout", 2);
        if (GetLastError() != 12002) fail_http("timeout");
        return;
    }
    for (;;) {
        char data[5];
        DWORD count, written;
        if (!read_data(request, data, sizeof(data), &count)) fail_http("read");
        if (!count) return;
        if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), data, count, &written, 0) || written != count)
            fail_http("stdout");
    }
}
