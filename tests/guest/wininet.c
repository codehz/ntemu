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
IMPORT BOOL InternetSetOptionW(HANDLE, DWORD, void*, DWORD);
IMPORT BOOL InternetQueryOptionW(HANDLE, DWORD, void*, DWORD*);
IMPORT HttpCallback InternetSetStatusCallbackW(HANDLE, HttpCallback);

enum { CLOSING = 70, COMPLETE = 100, PENDING = 997 };

static void callback(HANDLE request, ULONG_PTR context, DWORD status, void* info, DWORD size) {
    if (status != COMPLETE && status != CLOSING) return;
    Transfer* t = (Transfer*)context;
    if (!t || t->request != request) test_fail("wrong context", 2);
    if (status == CLOSING) {
        SetEvent(t->closed);
        return;
    }
    if (size != sizeof(AsyncResult)) test_fail("wrong completion size", 2);
    AsyncResult* result = info;
    t->error = result->error;
    t->status = (DWORD)result->result;
    SetEvent(t->ready);
}

// WinINet may satisfy a buffered read inline without sending REQUEST_COMPLETE.
static BOOL pending(BOOL success, const char* stage) {
    if (success) return 0;
    if (GetLastError() != PENDING) fail_http(stage);
    return 1;
}

static void complete(Transfer* t, const char* stage) {
    wait_for(t->ready, stage);
    if (t->error) report_error(stage, t->error);
    if (!t->status) test_fail(stage, 2);
}

static void open_async(Transfer* t, HANDLE connection, DWORD flags, Wide method, Wide path) {
    prepare(t);
    t->request = HttpOpenRequestW(connection, method, path, 0, 0, 0, 0x84400000 | flags, (ULONG_PTR)t);
    if (!t->request) fail_http("request");
    DWORD timeout = 300;
    if (failure == 't' && !InternetSetOptionW(t->request, 6, &timeout, sizeof(timeout))) fail_http("timeouts");
    if (InternetSetStatusCallbackW(t->request, callback) == (HttpCallback)-1) fail_http("callback");
}

static void start(Transfer* t, HANDLE connection, DWORD flags, Wide path) {
    open_async(t, connection, flags, L"GET", path);
    if (pending(HttpSendRequestW(t->request, 0, 0, 0, 0), "async send")) complete(t, "send callback");
}

static BOOL begin_read(Transfer* t) {
    return pending(InternetReadFile(t->request, t->data, sizeof(t->data), &t->count), "async read");
}

static void drain(Transfer* t, BOOL waiting) {
    for (;;) {
        if (waiting) complete(t, "read callback");
        if (!t->count) break;
        emit(t);
        waiting = begin_read(t);
    }
    if (!InternetCloseHandle(t->request)) fail_http("async close");
    finish(t);
}

static BOOL write_async(HANDLE context, const void* bytes, DWORD size, DWORD* written) {
    Transfer* t = context;
    if (pending(InternetWriteFile(t->request, bytes, size, written), "async write")) {
        BOOL cancel = failure == 'x' && WaitForSingleObject(t->ready, 150) == WAIT_TIMEOUT;
        if (cancel && !InternetCloseHandle(t->request)) fail_http("cancel write");
        if (cancel || failure != 'x') wait_for(t->ready, "write callback");
        if (!t->status || t->error || cancel) {
            if (!cancel && !InternetCloseHandle(t->request)) fail_http("close write");
            finish(t);
            report_error("write", t->error);
        }
    }
    return 1;
}

static void bulk(HANDLE connection, DWORD flags) {
    static Transfer t;
    open_async(&t, connection, flags, L"POST", bulk_path());
    DWORD timeout = 500;
    if (failure == 'z' && !InternetSetOptionW(t.request, 5, &timeout, sizeof(timeout))) fail_http("send timeout");
    InternetBuffers input = {.size = sizeof(input), .total = BULK_SIZE};
    if (pending(HttpSendRequestExW(t.request, &input, 0, 0, (ULONG_PTR)&t), "bulk begin"))
        complete(&t, "bulk begin callback");
    bulk_upload(&t, write_async);
    if (pending(HttpEndRequestW(t.request, 0, 0, (ULONG_PTR)&t), "bulk end")) complete(&t, "bulk end callback");
    drain(&t, begin_read(&t));
}

static void post_async(HANDLE connection, DWORD flags) {
    static Transfer post;
    open_async(&post, connection, flags, L"POST", L"/stream");
    InternetBuffers input = {.size = sizeof(input), .headers = headers, .header_length = HEADER_LEN,
                             .total = sizeof(body)};
    if (pending(HttpSendRequestExW(post.request, &input, 0, 0, (ULONG_PTR)&post), "begin upload"))
        complete(&post, "begin callback");
    upload(&post, write_async, 0);
    if (pending(HttpEndRequestW(post.request, 0, 0, (ULONG_PTR)&post), "end upload"))
        complete(&post, "end callback");
    drain(&post, begin_read(&post));
}

static void send_failure(HANDLE connection, DWORD flags) {
    static Transfer t;
    open_async(&t, connection, flags, L"POST", L"/stream");
    InternetBuffers input = {.size = sizeof(input), .headers = headers, .header_length = HEADER_LEN,
                             .total = sizeof(body)};
    if (!pending(HttpSendRequestExW(t.request, &input, 0, 0, (ULONG_PTR)&t), "immediate send"))
        test_fail("expected pending send", 2);
    wait_for(t.ready, "send error callback");
    if (t.status || !t.error) test_fail("expected send error", 2);
    if (!InternetCloseHandle(t.request)) fail_http("close failed request");
    finish(&t);
    report_error("callback", t.error);
}

static void read_failure(HANDLE connection, DWORD flags) {
    static Transfer t, trigger;
    start(&t, connection, flags, failure == 't' ? L"/pending" : L"/reset");
    if (!begin_read(&t)) test_fail("expected pending read", 2);
    if (failure == 'r') {
        start(&trigger, connection, flags, L"/release");
        drain(&trigger, begin_read(&trigger));
    }
    wait_for(t.ready, "read error callback");
    if (t.status || !t.error) test_fail("expected read error", 2);
    if (!InternetCloseHandle(t.request)) fail_http("close failed read");
    finish(&t);
    if (protocol) return;
    report_error("callback", t.error);
}

static void run_async(HANDLE connection, DWORD flags) {
    static Transfer held, release;
    start(&held, connection, flags, L"/hold");
    if (!begin_read(&held)) test_fail("expected pending read", 2);
    start(&release, connection, flags, L"/release");
    drain(&release, begin_read(&release));
    drain(&held, 1);
    if (!protocol) post_async(connection, flags);

    static Transfer cancel;
    start(&cancel, connection, flags, L"/pending");
    if (!begin_read(&cancel)) test_fail("expected pending read", 2);
    static Transfer survivor;
    if (protocol) {
        start(&survivor, connection, flags, L"/survive");
        if (!begin_read(&survivor)) test_fail("expected survivor read", 2);
    }
    if (!InternetCloseHandle(cancel.request)) fail_http("cancel");
    wait_for(cancel.ready, "cancel callback");
    if (cancel.status || cancel.error != 12017) test_fail("cancel error", 2);
    finish(&cancel);
    if (protocol) {
        drain(&survivor, 1);
        failure = 'r';
        read_failure(connection, flags);
        post_async(connection, flags);
    }
}

IMPORT BOOL HttpAddRequestHeadersW(HANDLE, Wide, DWORD, DWORD);

static void authenticate(HANDLE connection, DWORD flags) {
    HANDLE request = HttpOpenRequestW(connection, L"POST", target, 0, 0, 0, flags | 0x84600200, 0);
    if (!request) fail_http("auth request");
    DWORD tried = 0;
    for (;;) {
        if (!HttpSendRequestW(request, 0, 0, body, sizeof(body))) fail_http("auth send");
        DWORD status, size = sizeof(status);
        if (!HttpQueryInfoW(request, STATUS_NUMBER, &status, &size, 0)) fail_http("auth status");
        if (status != 401 && status != 407) {
            read_http(POST, request, status, InternetReadFile);
            break;
        }
        BOOL proxy_auth = status == 407;
        if (proxy_auth && !named_proxy) test_fail("unexpected proxy", 2);
        if (tried & (1u << proxy_auth)) test_fail("rejected", 3);
        WORD user[] = L"origin", bridge[] = L"bridge", good[] = L"fixture", transit[] = L"transit", bad[] = L"wrong";
        DWORD option = proxy_auth ? 43 : 28; // INTERNET_OPTION_[PROXY_]USERNAME, PASSWORD
        if (!InternetSetOptionW(request, option, proxy_auth ? bridge : user, sizeof(user) - 2) ||
            !InternetSetOptionW(request, option + 1, auth == 'w' ? bad : proxy_auth ? transit : good,
                                (auth == 'w' ? sizeof(bad) : sizeof(good)) - 2))
            fail_http("credentials");
        tried |= 1u << proxy_auth;
    }
    if (!InternetCloseHandle(request)) fail_http("auth close");
}

static void run(HANDLE connection, DWORD flags, enum Operation op) {
    // Keep alive, reload, and avoid persistent cache writes.
    BOOL post = op == POST || op == STREAM;
    if (policy && policy != 'l') flags |= 0x00200000; // INTERNET_FLAG_NO_AUTO_REDIRECT
    HANDLE request = HttpOpenRequestW(connection, post ? L"POST" : L"GET", paths[op],
                                      0, 0, 0, 0x84400000 | flags, 0);
    if (!request) fail_http("request");
    DWORD timeout = 300;
    if (op == TIMEOUT && !InternetSetOptionW(request, 6, &timeout, sizeof(timeout))) // INTERNET_OPTION_RECEIVE_TIMEOUT
        fail_http("timeouts");
    if (op == STREAM) {
        InternetBuffers input = {.size = sizeof(input), .headers = headers, .header_length = HEADER_LEN,
                                 .total = sizeof(body)};
        if (!HttpSendRequestExW(request, &input, 0, 0, 0)) fail_http("begin");
        upload(request, InternetWriteFile, 0);
        if (!HttpEndRequestW(request, 0, 0, 0)) fail_http("end");
    } else if (op == POST) {
        if (policy == 'c' && !HttpAddRequestHeadersW(request, origin_headers, (DWORD)-1, 0x20000000))
            fail_http("origin header");
        if (!HttpSendRequestW(request, headers, HEADER_LEN, body, sizeof(body))) fail_http("post");
    } else if (!HttpSendRequestW(request, 0, 0, 0, 0)) fail_http("send");
    DWORD status, size = sizeof(status);
    if (!HttpQueryInfoW(request, STATUS_NUMBER, &status, &size, 0)) fail_http("status");
    if (protocol) {
        DWORD used, len = sizeof(used);
        if (!InternetQueryOptionW(request, 149, &used, &len)) fail_http("HTTP_PROTOCOL_USED");
        if (used != (protocol == 'h' ? 2u : 0u)) test_fail("unexpected protocol", 2);
    }
    if (policy == 'c' || policy == 'b') {
        if (policy == 'c' ? status != 302 : (status != 307 && status != 308)) test_fail("redirect status", 2);
        size = sizeof(destination);
        if (!HttpQueryInfoW(request, 33, destination, &size, 0)) fail_http("location");
    } else read_http(op, request, status, InternetReadFile);
    if (!InternetCloseHandle(request)) fail_http("close request");
}

void mainCRTStartup(void) {
    Wide host;
    DWORD flags;
    WORD port = http_port(&host, &flags);
    HANDLE session = InternetOpenW(L"ntemu", named_proxy ? 3 : 1, named_proxy, 0, async_mode ? HTTP_ASYNC : 0);
    if (!session) fail_http("open");
    DWORD http2 = 2; // HTTP_PROTOCOL_FLAG_HTTP2
    if (protocol && !InternetSetOptionW(session, 148, &http2, sizeof(http2))) fail_http("ENABLE_HTTP_PROTOCOL");
    HANDLE connection = InternetConnectW(session, host, port, 0, 0, 3, 0, 0);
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
    else for (enum Operation op = REDIRECT; op < END; ++op) {
        // HttpSendRequestExW adds Content-Length even with Transfer-Encoding: chunked.
        if (op != CHUNKED) run(connection, flags, op);
    }
    if (policy == 'b') {
        // Explicit one-hop replay: only accept a root-relative URL on this connection.
        if (destination[0] != '/' || destination[1] == '/' || destination[1] == '\\')
            test_fail("unexpected replay target", 2);
        paths[POST] = destination;
        policy = 'f'; // final response must be 200, with automatic redirects still disabled
        run(connection, flags, POST);
    }
    if (policy == 'c') {
        follow_location(port);
        if (!InternetCloseHandle(connection)) fail_http("close origin");
        connection = InternetConnectW(session, L"127.0.0.1", port, 0, 0, 3, 0, 0);
        if (!connection) fail_http("redirect connect");
        run(connection, flags, REDIRECT);
    }
    if (!InternetCloseHandle(connection) || !InternetCloseHandle(session))
        fail_http("close");
    ExitProcess(0);
}
