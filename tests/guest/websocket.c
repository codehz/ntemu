#include "http.h"

IMPORT HANDLE WinHttpOpen(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE WinHttpConnect(HANDLE, Wide, WORD, DWORD);
IMPORT HANDLE WinHttpOpenRequest(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD);
IMPORT BOOL WinHttpSetOption(HANDLE, DWORD, void*, DWORD);
IMPORT BOOL WinHttpSendRequest(HANDLE, Wide, DWORD, void*, DWORD, DWORD, ULONG_PTR);
IMPORT BOOL WinHttpReceiveResponse(HANDLE, void*);
IMPORT BOOL WinHttpQueryHeaders(HANDLE, DWORD, Wide, void*, DWORD*, DWORD*);
IMPORT BOOL WinHttpSetCredentials(HANDLE, DWORD, DWORD, Wide, Wide, void*);
IMPORT HttpCallback WinHttpSetStatusCallback(HANDLE, HttpCallback, DWORD, ULONG_PTR);
IMPORT BOOL WinHttpCloseHandle(HANDLE);
IMPORT HANDLE WinHttpWebSocketCompleteUpgrade(HANDLE, ULONG_PTR);
IMPORT DWORD WinHttpWebSocketSend(HANDLE, DWORD, void*, DWORD);
IMPORT DWORD WinHttpWebSocketReceive(HANDLE, void*, DWORD, DWORD*, DWORD*);
IMPORT DWORD WinHttpWebSocketClose(HANDLE, WORD, void*, DWORD);
IMPORT DWORD WinHttpWebSocketShutdown(HANDLE, WORD, void*, DWORD);
IMPORT DWORD WinHttpWebSocketQueryCloseStatus(HANDLE, WORD*, void*, DWORD, DWORD*);

enum { CLOSING = 0x800, HEADERS = 0x20000, READ = 0x80000, WRITTEN = 0x100000,
       ERROR = 0x200000, SENT = 0x400000, CLOSED = 0x2000000, SHUTDOWN = 0x4000000 };
enum { BINARY, BINARY_PART, TEXT, TEXT_PART, CLOSE };
typedef struct { DWORD count, type; } Message;
typedef struct { Transfer io; Message message; HANDLE sent; } Socket;

static void callback(HANDLE handle, ULONG_PTR context, DWORD status, void* info, DWORD size) {
    Socket* s = (Socket*)context;
    if (!s || handle != s->io.request) test_fail("callback context", 2);
    if (status == CLOSING) { SetEvent(s->io.closed); return; }
    if (status == WRITTEN) { SetEvent(s->sent); return; }
    if (status == READ) {
        if (size != sizeof(Message)) test_fail("receive status", 2);
        s->message = *(Message*)info;
    }
    if (status == ERROR) s->io.error = ((AsyncResult*)info)->error;
    s->io.status = status;
    SetEvent(s->io.ready);
}

static void expect(Socket* s, DWORD status) {
    if (!async_mode) return;
    wait_for(s->io.ready, "completion");
    if (s->io.status != status) report_error("completion", s->io.error);
}

static void attach(Socket* s, HANDLE handle, DWORD mask) {
    if (!handle) fail_http("open");
    s->io.request = handle;
    if (!async_mode) return;
    prepare(&s->io);
    s->sent = CreateEventA(0, 0, 0, 0);
    if (!s->sent || WinHttpSetStatusCallback(handle, callback, mask | ERROR | CLOSING, 0) == (HttpCallback)-1)
        fail_http("callback");
}

static void release(Socket* s) {
    if (!WinHttpCloseHandle(s->io.request)) fail_http("close handle");
    if (async_mode) {
        finish(&s->io);
        CloseHandle(s->sent);
    }
}

static void upgrade(Socket* s, HANDLE connection, DWORD flags) {
    Socket req = {0};
    HANDLE request = WinHttpOpenRequest(connection, L"GET", target, 0, 0, 0, flags);
    attach(&req, request, SENT | HEADERS);
    if (!async_mode && flags && WinHttpSetStatusCallback(request, secure_failure, SECURE_FAILURE, 0) == (HttpCallback)-1)
        fail_http("secure callback");
    if (!WinHttpSetOption(request, 114, 0, 0)) fail_http("upgrade option");
    for (int attempt = 0;; ++attempt) {
        if (!WinHttpSendRequest(request, 0, 0, 0, 0, 0, (ULONG_PTR)&req)) fail_http("send");
        expect(&req, SENT);
        if (!WinHttpReceiveResponse(request, 0)) fail_http("response");
        expect(&req, HEADERS);
        DWORD code, len = sizeof(code);
        if (!WinHttpQueryHeaders(request, STATUS_NUMBER, 0, &code, &len, 0)) fail_http("status");
        if (code == 101) break;
        if (attempt || code != 407 || !named_proxy ||
            !WinHttpSetCredentials(request, 1, 1, L"bridge", L"transit", 0)) report_error("upgrade", code);
    }
    attach(s, WinHttpWebSocketCompleteUpgrade(request, (ULONG_PTR)s), READ | WRITTEN | CLOSED | SHUTDOWN);
    release(&req);
}

static void send_part(Socket* s, DWORD type, void* data, DWORD len) {
    DWORD error = WinHttpWebSocketSend(s->io.request, type, data, len);
    if (error) report_error("send frame", error);
    if (async_mode) wait_for(s->sent, "write");
}

static DWORD receive(Socket* s) {
    return WinHttpWebSocketReceive(s->io.request, s->io.data, sizeof(s->io.data),
                                  async_mode ? 0 : &s->message.count, async_mode ? 0 : &s->message.type);
}

static void message(Socket* s, DWORD type, const char* data, DWORD len, BOOL waiting) {
    DWORD pos = 0;
    do {
        if (!waiting) {
            DWORD error = receive(s);
            if (error) report_error("receive", error);
        }
        waiting = 0;
        expect(s, READ);
        Message m = s->message;
        if ((m.type != type && m.type != type + 1) || m.count > len - pos) test_fail("frame", 2);
        for (DWORD i = 0; i < m.count; ++i)
            if (s->io.data[i] != data[pos++]) test_fail("payload", 2);
    } while (s->message.type != type);
    if (pos != len) test_fail("short message", 2);
}

void mainCRTStartup(void) {
    Wide host;
    DWORD flags;
    // Protocol fixtures use fixed storage so asynchronous buffers stay alive.
    WORD port = http_port(&host, &flags);
    HANDLE session = WinHttpOpen(L"ntemu", named_proxy ? 3 : 1, named_proxy, 0, async_mode ? HTTP_ASYNC : 0);
    HANDLE connection = WinHttpConnect(session, host, port, 0);
    if (!connection) fail_http("connect");
    Socket s = {0};
    upgrade(&s, connection, flags);
    if (target[1] == 'l') {
        static BYTE data[131071];
        static BYTE received[4093];
        DWORD sizes[] = {2, 125, 126, 65535, 65536, sizeof(data)};
        DWORD empty_error = WinHttpWebSocketSend(s.io.request, BINARY, data, 0);
        if (empty_error != 87) report_error("empty message", empty_error);
        for (DWORD k = 0; k < sizeof(sizes) / sizeof(*sizes); ++k) {
            DWORD size = sizes[k], pos = 0;
            for (DWORD i = 0; i < size; ++i) data[i] = (BYTE)(i * 31 + k);
            send_part(&s, BINARY_PART, data, size - 1);
            send_part(&s, BINARY, data + size - 1, 1);
            do {
                DWORD error = WinHttpWebSocketReceive(s.io.request, received, sizeof(received),
                    async_mode ? 0 : &s.message.count, async_mode ? 0 : &s.message.type);
                if (error) report_error("large receive", error);
                expect(&s, READ);
                if (s.message.count > size - pos ||
                    (s.message.type != BINARY && s.message.type != BINARY_PART)) test_fail("large framing", 2);
                for (DWORD i = 0; i < s.message.count; ++i)
                    if (received[i] != data[pos++]) test_fail("large payload", 2);
            } while (s.message.type != BINARY);
            if (pos != size) test_fail("large length", 2);
        }
    } else if (target[1] == 'k') {
        DWORD interval = 15000;
        if (!WinHttpSetOption(s.io.request, 116, &interval, sizeof(interval))) fail_http("keepalive interval");
        DWORD error = receive(&s);
        if (error) report_error("keepalive receive", error);
        if (async_mode && WaitForSingleObject(s.io.ready, 40000) != WAIT_OBJECT_0) test_fail("keepalive wait", 2);
        if ((async_mode && s.io.status != READ) || s.message.type != TEXT ||
            s.message.count != 5) test_fail("keepalive message", 2);
        for (DWORD i = 0; i < 5; ++i) if (s.io.data[i] != "alive"[i]) test_fail("keepalive payload", 2);
        send_part(&s, TEXT, "alive", 5);
        if (receive(&s)) test_fail("keepalive close", 2);
        expect(&s, READ);
        if (s.message.type != CLOSE || WinHttpWebSocketClose(s.io.request, 1000, 0, 0))
            test_fail("keepalive close frame", 2);
        expect(&s, CLOSED);
    } else if (target[1] == 'h') {
        DWORD error = WinHttpWebSocketShutdown(s.io.request, 1000, "bye", 3);
        if (error) report_error("shutdown", error);
        expect(&s, SHUTDOWN);
        error = WinHttpWebSocketSend(s.io.request, TEXT, "x", 1);
        if (error != 4317) report_error("send after shutdown", error);
        if (receive(&s)) test_fail("shutdown peer close", 2);
        expect(&s, READ);
        WORD code;
        char reason[8];
        DWORD length;
        if (s.message.type != CLOSE || WinHttpWebSocketQueryCloseStatus(s.io.request, &code, reason,
            sizeof(reason), &length) || code != 1000 || length != 2 || reason[0] != 'o' || reason[1] != 'k')
            test_fail("shutdown close status", 2);
        if (async_mode) {
            if (!WinHttpCloseHandle(s.io.request)) fail_http("shutdown handle close");
            finish(&s.io);
            CloseHandle(s.sent);
        }
    } else if (target[1] == 'd') {
        DWORD error = receive(&s);
        if (error != 12029 && error != 12030) report_error("disconnect", error);
    } else if (target[1] == 'c') {
        if (receive(&s)) test_fail("pending receive", 2);
        if (!WinHttpCloseHandle(s.io.request)) fail_http("cancel receive");
        expect(&s, ERROR);
        finish(&s.io);
        CloseHandle(s.sent);
        if (s.io.error != 12017) report_error("cancel", s.io.error);
    } else {
        for (int i = 0; i < 8; ++i) {
            if (async_mode && receive(&s)) test_fail("pending duplex receive", 2);
            send_part(&s, TEXT_PART, "hel", 3);
            send_part(&s, TEXT, "lo", 2);
            message(&s, TEXT, "world", 5, async_mode);
            send_part(&s, BINARY_PART, body, 3);
            send_part(&s, BINARY, body + 3, sizeof(body) - 3);
            message(&s, BINARY, body, sizeof(body), 0);
        }
        if (receive(&s)) test_fail("peer close", 2);
        expect(&s, READ);
        if (s.message.type != CLOSE) test_fail("close frame", 2);
        WORD code;
        char reason[8];
        DWORD length;
        if (WinHttpWebSocketQueryCloseStatus(s.io.request, &code, reason, sizeof(reason), &length) ||
            code != 1000 || length != 2 || reason[0] != 'o' || reason[1] != 'k') test_fail("close reason", 2);
        DWORD error = WinHttpWebSocketClose(s.io.request, 1000, 0, 0);
        if (error) report_error("close", error);
        expect(&s, CLOSED);
    }
    if (target[1] != 'c' && !(target[1] == 'h' && async_mode)) release(&s);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    ExitProcess(0);
}
