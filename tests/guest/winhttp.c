#include "http.h"

IMPORT HANDLE WinHttpOpen(Wide, DWORD, Wide, Wide, DWORD);
IMPORT HANDLE WinHttpConnect(HANDLE, Wide, WORD, DWORD);
IMPORT HANDLE WinHttpOpenRequest(HANDLE, Wide, Wide, Wide, Wide, Wide*, DWORD);
IMPORT BOOL WinHttpSendRequest(HANDLE, Wide, DWORD, void*, DWORD, DWORD, ULONG_PTR);
IMPORT BOOL WinHttpReceiveResponse(HANDLE, void*);
IMPORT BOOL WinHttpQueryHeaders(HANDLE, DWORD, Wide, void*, DWORD*, DWORD*);
IMPORT BOOL WinHttpQueryOption(HANDLE, DWORD, void*, DWORD*);
IMPORT BOOL WinHttpReadData(HANDLE, void*, DWORD, DWORD*);
IMPORT BOOL WinHttpCloseHandle(HANDLE);
IMPORT BOOL WinHttpWriteData(HANDLE, const void*, DWORD, DWORD*);
IMPORT BOOL WinHttpSetTimeouts(HANDLE, int, int, int, int);
IMPORT HttpCallback WinHttpSetStatusCallback(HANDLE, HttpCallback, DWORD, ULONG_PTR);

enum { CLOSING = 0x800, HEADERS = 0x20000, READ = 0x80000, WRITTEN = 0x100000,
       ERROR = 0x200000, SENT = 0x400000 };

static void callback(HANDLE request, ULONG_PTR context, DWORD status, void* info, DWORD size) {
    if (status == SECURE_FAILURE) return secure_failure(request, context, status, info, size);
    Transfer* t = (Transfer*)context;
    if (!t || t->request != request) test_fail("wrong context", 2);
    if (status == CLOSING) {
        SetEvent(t->closed);
        return;
    }
    if (status == READ) {
        if (size && info != t->data) test_fail("wrong buffer", 2);
        t->count = size;
    }
    if (status == WRITTEN) {
        if (!info || size != sizeof(DWORD)) test_fail("write result", 2);
        t->count = *(DWORD*)info;
    }
    if (status == ERROR) {
        if (!info || size != sizeof(AsyncResult)) test_fail("error result", 2);
        t->operation = ((AsyncResult*)info)->result;
        t->error = ((AsyncResult*)info)->error;
    }
    t->status = status;
    SetEvent(t->ready);
}

static void expect(Transfer* t, DWORD status, const char* stage) {
    wait_for(t->ready, stage);
    if (t->status != status) test_fail(stage, 2);
}

static void open_async(Transfer* t, HANDLE connection, DWORD flags, Wide method, Wide path) {
    prepare(t);
    t->request = WinHttpOpenRequest(connection, method, path, 0, 0, 0, flags);
    if (!t->request) fail_http("request");
    if (failure == 't' && !WinHttpSetTimeouts(t->request, 0, 3000, 3000, 300)) fail_http("timeouts");
    if (WinHttpSetStatusCallback(t->request, callback, SENT | HEADERS | READ | WRITTEN | ERROR | CLOSING | SECURE_FAILURE, 0)
        == (HttpCallback)-1) fail_http("callback");
}

static void start(Transfer* t, HANDLE connection, DWORD flags, Wide path) {
    open_async(t, connection, flags, L"GET", path);
    if (!WinHttpSendRequest(t->request, 0, 0, 0, 0, 0, (ULONG_PTR)t)) fail_http("async send");
    expect(t, SENT, "send callback");
    if (!WinHttpReceiveResponse(t->request, 0)) fail_http("async receive");
    expect(t, HEADERS, "headers callback");
}

static void begin_read(Transfer* t) {
    if (!WinHttpReadData(t->request, t->data, sizeof(t->data), 0)) fail_http("async read");
}

static void drain(Transfer* t) {
    for (;;) {
        expect(t, READ, "read callback");
        if (!t->count) break;
        emit(t);
        begin_read(t);
    }
    if (!WinHttpCloseHandle(t->request)) fail_http("async close");
    finish(t);
}

static BOOL write_async(HANDLE context, const void* bytes, DWORD size, DWORD* written) {
    Transfer* t = context;
    if (!WinHttpWriteData(t->request, bytes, size, 0)) return 0;
    if (failure == 'x' && WaitForSingleObject(t->ready, 150) == WAIT_TIMEOUT) {
        if (!WinHttpCloseHandle(t->request)) fail_http("cancel write");
        expect(t, ERROR, "cancel write callback");
        finish(t);
        report_error("write", t->error);
    }
    if (failure != 'x') wait_for(t->ready, "write callback");
    if (t->status == ERROR) {
        if (!WinHttpCloseHandle(t->request)) fail_http("close write");
        finish(t);
        report_error("write", t->error);
    }
    if (t->status != WRITTEN) test_fail("write status", 2);
    *written = t->count;
    return 1;
}

static void bulk(HANDLE connection, DWORD flags) {
    static Transfer t;
    open_async(&t, connection, flags, L"POST", bulk_path());
    if (failure == 'z' && !WinHttpSetTimeouts(t.request, 0, 3000, 500, 5000)) fail_http("send timeout");
    if (!WinHttpSendRequest(t.request, 0, 0, 0, 0, BULK_SIZE, (ULONG_PTR)&t)) fail_http("bulk begin");
    expect(&t, SENT, "bulk begin");
    bulk_upload(&t, write_async);
    if (!WinHttpReceiveResponse(t.request, 0)) fail_http("bulk receive");
    expect(&t, HEADERS, "bulk headers");
    begin_read(&t);
    drain(&t);
}

static void post_async(HANDLE connection, DWORD flags, enum Operation op) {
    Transfer post = {0};
    open_async(&post, connection, flags, L"POST", paths[op]);
    if (!WinHttpSendRequest(post.request, op == CHUNKED ? chunk_headers : headers, (DWORD)-1,
                            0, 0, op == CHUNKED ? 0 : sizeof(body), (ULONG_PTR)&post))
        fail_http("begin upload");
    expect(&post, SENT, "upload callback");
    upload(&post, write_async, op == CHUNKED);
    if (!WinHttpReceiveResponse(post.request, 0)) fail_http("upload response");
    expect(&post, HEADERS, "upload headers");
    begin_read(&post);
    drain(&post);
}

static void send_failure(HANDLE connection, DWORD flags) {
    static Transfer t;
    open_async(&t, connection, flags, L"POST", L"/stream");
    if (!WinHttpSendRequest(t.request, headers, HEADER_LEN, 0, 0, sizeof(body), (ULONG_PTR)&t))
        fail_http("immediate send");
    expect(&t, ERROR, "expected send error");
    if (t.operation != 5) test_fail("not API_SEND_REQUEST", 2);
    if (!WinHttpCloseHandle(t.request)) fail_http("close failed request");
    finish(&t);
    report_error("callback", t.error);
}

static void read_failure(HANDLE connection, DWORD flags) {
    static Transfer t, trigger;
    start(&t, connection, flags, failure == 't' ? L"/pending" : L"/reset");
    begin_read(&t);
    if (failure == 'r') {
        start(&trigger, connection, flags, L"/release");
        begin_read(&trigger);
        drain(&trigger);
    }
    expect(&t, ERROR, "expected read error");
    if (t.operation != 3) test_fail("not API_READ_DATA", 2);
    if (!WinHttpCloseHandle(t.request)) fail_http("close failed read");
    finish(&t);
    if (protocol) {
        if (!t.error) test_fail("missing reset error", 2);
        return;
    }
    report_error("callback", t.error);
}

static void run_async(HANDLE connection, DWORD flags) {
    static Transfer held, release;
    start(&held, connection, flags, L"/hold");
    begin_read(&held);
    start(&release, connection, flags, L"/release");
    begin_read(&release);
    drain(&release);
    drain(&held);
    if (!protocol) {
        post_async(connection, flags, STREAM);
        post_async(connection, flags, CHUNKED);
    }

    static Transfer cancel;
    start(&cancel, connection, flags, L"/pending");
    begin_read(&cancel);
    static Transfer survivor;
    if (protocol) {
        start(&survivor, connection, flags, L"/survive");
        begin_read(&survivor);
    }
    if (!WinHttpCloseHandle(cancel.request)) fail_http("cancel");
    expect(&cancel, ERROR, "cancel callback");
    if (cancel.error != 12017) test_fail("cancel error", 2);
    finish(&cancel);
    if (protocol) {
        drain(&survivor);
        failure = 'r';
        read_failure(connection, flags);
        post_async(connection, flags, STREAM);
    }
}

IMPORT BOOL WinHttpSetOption(HANDLE, DWORD, void*, DWORD);
IMPORT BOOL WinHttpAddRequestHeaders(HANDLE, Wide, DWORD, DWORD);

IMPORT BOOL WinHttpQueryAuthSchemes(HANDLE, DWORD*, DWORD*, DWORD*);
IMPORT BOOL WinHttpSetCredentials(HANDLE, DWORD, DWORD, Wide, Wide, void*);

static void authenticate(HANDLE connection, DWORD flags) {
    HANDLE request = WinHttpOpenRequest(connection, L"POST", target, 0, 0, 0, flags);
    if (!request) fail_http("auth request");
    DWORD tried = 0;
    for (;;) {
        if (!WinHttpSendRequest(request, 0, 0, body, sizeof(body), sizeof(body), 0)) fail_http("auth send");
        if (!WinHttpReceiveResponse(request, 0)) fail_http("auth receive");
        DWORD status, size = sizeof(status);
        if (!WinHttpQueryHeaders(request, STATUS_NUMBER, 0, &status, &size, 0)) fail_http("auth status");
        if (status != 401 && status != 407) {
            read_http(POST, request, status, WinHttpReadData);
            break;
        }
        BOOL proxy_auth = status == 407;
        if (tried & (1u << proxy_auth)) test_fail("rejected", 3);
        DWORD schemes, first, scope;
        if (!WinHttpQueryAuthSchemes(request, &schemes, &first, &scope)) fail_http("schemes");
        DWORD scheme = schemes & 8 ? 8 : schemes & 1; // Digest before Basic
        if (scope != (DWORD)proxy_auth || !scheme || (proxy_auth && !named_proxy)) test_fail("unexpected challenge", 2);
        Wide password = auth == 'w' ? L"wrong" : proxy_auth ? L"transit" : L"fixture";
        if (!WinHttpSetCredentials(request, scope, scheme, proxy_auth ? L"bridge" : L"origin", password, 0))
            fail_http("credentials");
        tried |= 1u << proxy_auth;
    }
    if (!WinHttpCloseHandle(request)) fail_http("auth close");
}

static void run(HANDLE connection, DWORD flags, enum Operation op) {
    BOOL post = op == POST || op == STREAM || op == CHUNKED;
    HANDLE request = WinHttpOpenRequest(connection, post ? L"POST" : L"GET", paths[op], 0, 0, 0, flags);
    if (!request) fail_http("request");
    if (flags && WinHttpSetStatusCallback(request, secure_failure, SECURE_FAILURE, 0) == (HttpCallback)-1)
        fail_http("secure callback");
    if (op == TIMEOUT && !WinHttpSetTimeouts(request, 0, 3000, 3000, 300)) fail_http("timeouts");
    if (policy) {
        DWORD option = policy == 'l' ? 89 : 88; // MAX_HTTP_AUTOMATIC_REDIRECTS / REDIRECT_POLICY
        DWORD value = policy == 'l' ? 2 : 0;
        if (!WinHttpSetOption(request, option, &value, sizeof(value))) fail_http("redirect policy");
    }
    if (policy == 'c' && !WinHttpAddRequestHeaders(request, origin_headers, (DWORD)-1, 0x20000000))
        fail_http("origin header");
    BOOL sent = !post ? WinHttpSendRequest(request, 0, 0, 0, 0, 0, 0) :
        WinHttpSendRequest(request, op == CHUNKED ? chunk_headers : headers, (DWORD)-1, op == POST ? body : 0,
                           op == POST ? sizeof(body) : 0, op == CHUNKED ? 0 : sizeof(body), 0);
    if (!sent) fail_http("send");
    if (op == STREAM || op == CHUNKED) upload(request, WinHttpWriteData, op == CHUNKED);
    if (!WinHttpReceiveResponse(request, 0)) fail_http("receive");
    DWORD status, size = sizeof(status);
    if (!WinHttpQueryHeaders(request, STATUS_NUMBER, 0, &status, &size, 0)) fail_http("status");
    if (protocol) {
        DWORD used, len = sizeof(used);
        if (!WinHttpQueryOption(request, 134, &used, &len)) fail_http("HTTP_PROTOCOL_USED");
        if (used != (protocol == 'h' ? 1u : 0u)) test_fail("unexpected protocol", 2);
    }
    if (policy == 'c') {
        if (status != 302) test_fail("redirect status", 2);
        size = sizeof(destination);
        if (!WinHttpQueryHeaders(request, 33, 0, destination, &size, 0)) fail_http("location");
    } else read_http(op, request, status, WinHttpReadData);
    if (!WinHttpCloseHandle(request)) fail_http("close request");
}

void mainCRTStartup(void) {
    Wide host;
    DWORD flags;
    WORD port = http_port(&host, &flags);
    HANDLE session = WinHttpOpen(L"ntemu", named_proxy ? 3 : 1, named_proxy, 0, async_mode ? HTTP_ASYNC : 0);
    if (!session) fail_http("open");
    DWORD http2 = 1; // WINHTTP_PROTOCOL_FLAG_HTTP2
    if (protocol && !WinHttpSetOption(session, 133, &http2, sizeof(http2))) fail_http("ENABLE_HTTP_PROTOCOL");
    HANDLE connection = WinHttpConnect(session, host, port, 0);
    if (!connection) fail_http("connect");
    if (failure == 'g' || failure == 'x' || failure == 'z') bulk(connection, flags);
    else if (failure == 'r' || failure == 't') read_failure(connection, flags);
    else if (failure) send_failure(connection, flags);
    else if (async_mode) run_async(connection, flags);
    else if (auth) authenticate(connection, flags);
    else if (protocol && !*target) {
        run(connection, flags, RECOVER);
        run(connection, flags, POST);
        run(connection, flags, STREAM);
    }
    else if (*target) run(connection, flags, POST);
    else for (enum Operation op = REDIRECT; op < END; ++op) run(connection, flags, op);
    if (policy == 'c') {
        follow_location(port);
        if (!WinHttpCloseHandle(connection)) fail_http("close origin");
        connection = WinHttpConnect(session, L"127.0.0.1", port, 0);
        if (!connection) fail_http("redirect connect");
        run(connection, flags, REDIRECT);
    }
    if (!WinHttpCloseHandle(connection) || !WinHttpCloseHandle(session))
        fail_http("close");
    ExitProcess(0);
}
