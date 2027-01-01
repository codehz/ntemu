#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("alpc: " #x "\n", __LINE__); } while (0)
#define VIEW_ATTR 0x40000000u
#define CONTEXT_ATTR (1u << 29)
#define HANDLE_ATTR 0x10000000u
#define SYNC_REQUEST 0x20000u
#define RELEASE_MESSAGE 0x10000u
#define REPLY 1u
#define INVALID_MESSAGE 0xc0000702u
#define PORT_DISCONNECTED 0xc0000037u

typedef struct { WORD length, maximum; WORD* text; } String;
typedef struct { DWORD length; HANDLE root; String* name; DWORD flags; void* sd; void* qos; } Object;
typedef struct {
    DWORD flags, qos_length, impersonation, tracking;
    ULONG_PTR max_message, bandwidth, pool, section, view, total;
    DWORD types, reserved;
} PortAttrs;
typedef struct {
    WORD data, total, type, offset;
    ULONG_PTR pid, tid;
    DWORD id;
    ULONG_PTR callback;
} Header;
typedef struct { Header header; ULONG_PTR value; } Message;
typedef struct { DWORD allocated, valid; ULONG_PTR storage[16]; } Attrs;
typedef struct { DWORD flags; HANDLE section; volatile DWORD* base; ULONG_PTR size; } View;
typedef struct { DWORD flags; HANDLE handle; DWORD type, access; } HandleAttr;
typedef struct { ULONG_PTR port, message; DWORD sequence, id, callback, pad; } Context;
_Static_assert(sizeof(Header) == 40 && sizeof(PortAttrs) == 72, "ALPC x64 ABI");

#define API(name, ...) static DWORD (__stdcall *name)(__VA_ARGS__)
API(NtAlpcCreatePort, HANDLE*, Object*, PortAttrs*);
API(NtAlpcConnectPort, HANDLE*, String*, Object*, PortAttrs*, DWORD, void*, Message*, DWORD*, Attrs*, Attrs*, long long*);
API(NtAlpcAcceptConnectPort, HANDLE*, HANDLE, DWORD, Object*, PortAttrs*, void*, Message*, Attrs*, BYTE);
API(NtAlpcSendWaitReceivePort, HANDLE, DWORD, Message*, Attrs*, Message*, ULONG_PTR*, Attrs*, long long*);
API(NtAlpcCreatePortSection, HANDLE, DWORD, HANDLE, ULONG_PTR, HANDLE*, ULONG_PTR*);
API(NtAlpcCreateSectionView, HANDLE, DWORD, View*);
API(NtAlpcDeleteSectionView, HANDLE, DWORD, volatile void*);
API(NtAlpcDeletePortSection, HANDLE, DWORD, HANDLE);
API(AlpcInitializeMessageAttribute, DWORD, Attrs*, ULONG_PTR, ULONG_PTR*);
static void* (__stdcall *AlpcGetMessageAttribute)(Attrs*, DWORD);
API(NtQueryObject, HANDLE, DWORD, void*, DWORD, DWORD*);
API(NtAlpcSetInformation, HANDLE, DWORD, void*, DWORD);
API(NtAlpcCancelMessage, HANDLE, DWORD, void*);
API(NtCreateIoCompletion, HANDLE*, DWORD, void*, DWORD);
API(NtRemoveIoCompletion, HANDLE, ULONG_PTR*, ULONG_PTR*, ULONG_PTR*, long long*);

static WORD path[] = L"\\RPC Control\\ntemu-alpc-async";
static String name = {sizeof(path) - 2, sizeof(path), path};
static PortAttrs limits = {.flags = 0x20000, .qos_length = 12, .impersonation = 2,
                           .max_message = 512, .section = 65536, .view = 65536, .total = 65536, .types = ~0u};
static long long timeout = -50000000;

static void receive(HANDLE port, Message* msg, Attrs* attrs) {
    ULONG_PTR size = sizeof(*msg);
    CHECK(!NtAlpcSendWaitReceivePort(port, 0, 0, 0, msg, &size, attrs, &timeout));
    CHECK(size == sizeof(*msg) && msg->header.data == sizeof(msg->value));
}

static DWORD request(HANDLE port, ULONG_PTR value, Attrs* attrs, Message* result, long long* due) {
    Message msg;
    test_zero(&msg, sizeof(msg));
    msg.header.data = sizeof(msg.value);
    msg.header.total = sizeof(msg);
    msg.value = value;
    ULONG_PTR size = sizeof(*result);
    return NtAlpcSendWaitReceivePort(port, SYNC_REQUEST, &msg, attrs, result, &size, 0, due);
}

static void reply(HANDLE port, Message* msg, ULONG_PTR value) {
    msg->value = value;
    CHECK(!NtAlpcSendWaitReceivePort(port, REPLY, msg, 0, 0, 0, 0, 0));
}

static void init_attrs(Attrs* a) {
    ULONG_PTR needed;
    test_zero(a, sizeof(*a));
    CHECK(!AlpcInitializeMessageAttribute(VIEW_ATTR | HANDLE_ATTR, a, sizeof(*a), &needed));
}

static void counts(HANDLE event, DWORD handles) {
    DWORD basic[14], size;
    CHECK(!NtQueryObject(event, 0, basic, sizeof(basic), &size));
    CHECK(size == sizeof(basic) && basic[2] == handles && basic[3] == handles + 1);
}

static DWORD send_event(HANDLE port, HANDLE event, DWORD value) {
    Message msg = {{8, sizeof(Message)}, value};
    Attrs attrs;
    init_attrs(&attrs);
    HandleAttr* h = AlpcGetMessageAttribute(&attrs, HANDLE_ATTR);
    h->flags = 0x10000;
    h->handle = event;
    attrs.valid = HANDLE_ATTR;
    CHECK(!NtAlpcSendWaitReceivePort(port, 0, &msg, &attrs, 0, 0, 0, &timeout));
    CHECK(msg.header.id);
    return msg.header.id;
}

static HANDLE receive_event(HANDLE port, Message* msg, DWORD value, DWORD id) {
    Attrs attrs;
    init_attrs(&attrs);
    receive(port, msg, &attrs);
    CHECK(msg->value == value && msg->header.id);
    CHECK(attrs.valid == (id ? HANDLE_ATTR | VIEW_ATTR : HANDLE_ATTR));
    if (id) {
        View* view = AlpcGetMessageAttribute(&attrs, VIEW_ATTR);
        CHECK(msg->header.id == id && view->base && view->size >= 4096 && view->base[1000] == value);
        CHECK(!NtAlpcDeleteSectionView(port, 0, view->base));
    }
    HandleAttr* h = AlpcGetMessageAttribute(&attrs, HANDLE_ATTR);
    CHECK(h->handle && WaitForSingleObject(h->handle, 0) == WAIT_TIMEOUT);
    return h->handle;
}

static void reply_event(HANDLE port, Message* msg, HANDLE event) {
    Attrs attrs;
    init_attrs(&attrs);
    HandleAttr* h = AlpcGetMessageAttribute(&attrs, HANDLE_ATTR);
    h->flags = 0x10000;
    h->handle = event;
    View* view = AlpcGetMessageAttribute(&attrs, VIEW_ATTR);
    ULONG_PTR actual;
    CHECK(!NtAlpcCreatePortSection(port, 0, 0, 65536, &view->section, &actual));
    view->size = 65536;
    CHECK(!NtAlpcCreateSectionView(port, 0, view));
    view->base[1000] = ++msg->value;
    attrs.valid = HANDLE_ATTR | VIEW_ATTR;
    CHECK(!NtAlpcSendWaitReceivePort(port, REPLY, msg, &attrs, 0, 0, 0, 0));
    CHECK(CloseHandle(event));
    CHECK(!NtAlpcDeleteSectionView(port, 0, view->base));
    CHECK(!NtAlpcDeletePortSection(port, 0, view->section));
}

static void child(void) {
    HANDLE port;
    Message msg;
    test_zero(&msg, sizeof(msg));
    msg.header.data = sizeof(msg.value);
    msg.header.total = sizeof(msg);
    msg.value = 11;
    DWORD size = sizeof(msg);
    CHECK(!NtAlpcConnectPort(&port, &name, 0, &limits, 0, 0, &msg, &size, 0, 0, &timeout));
    CHECK(msg.value == 12);

    Message second;
    receive(port, &msg, 0);
    CHECK(msg.value == 19 && (msg.header.type & 0xff) == 3);
    CHECK(NtAlpcSendWaitReceivePort(port, REPLY, &msg, 0, 0, 0, 0, 0) == 0xc000021f);
    receive(port, &msg, 0);
    reply(port, &msg, 22);
    receive(port, &msg, 0);
    reply(port, &msg, 32);
    receive(port, &msg, 0);
    receive(port, &second, 0); // First send must return before either reply.
    CHECK(msg.value == 41 && second.value == 51);
    reply(port, &second, 52);
    reply(port, &msg, 42);
    HANDLE a = receive_event(port, &msg, 81, 0);
    HANDLE b = receive_event(port, &second, 91, 0);
    reply_event(port, &second, b);
    reply_event(port, &msg, a);
    a = receive_event(port, &msg, 101, 0);
    reply_event(port, &msg, a);
    receive(port, &msg, 0);
    CHECK(msg.value == 131);
    reply(port, &msg, 132);
    receive(port, &msg, 0);
    if (msg.value == 61) {
        DWORD s = NtAlpcSendWaitReceivePort(port, REPLY, &msg, 0, 0, 0, 0, 0);
        CHECK(!s || s == 0xc000021f);
        receive(port, &msg, 0);
    }
    CHECK(msg.value == 141);
    a = receive_event(port, &msg, 111, 0);
    reply_event(port, &msg, a);
    a = receive_event(port, &msg, 121, 0);
    reply_event(port, &msg, a);
    receive(port, &msg, 0);
    CHECK(msg.value == 71);
    TerminateProcess(GetCurrentProcess(), 17);
    ExitProcess(1);
}

static DWORD submit(HANDLE port, ULONG_PTR value) {
    Message msg = {{8, sizeof(Message)}, value};
    Attrs attrs = {CONTEXT_ATTR, CONTEXT_ATTR};
    Context* context = AlpcGetMessageAttribute(&attrs, CONTEXT_ATTR);
    CHECK(context);
    context->message = value;
    CHECK(!NtAlpcSendWaitReceivePort(port, 0, &msg, &attrs, 0, 0, 0, &timeout));
    CHECK(msg.header.id && context->id == msg.header.id && context->message == value);
    return msg.header.id;
}

static void completion(HANDLE queue, DWORD id) {
    ULONG_PTR key, context, status[2];
    long long zero = 0;
    DWORD s = NtRemoveIoCompletion(queue, &key, &context, status, id ? &timeout : &zero);
    if (id) CHECK(!s && key == 123 && context == id && !(DWORD)status[0]);
    else CHECK(s == WAIT_TIMEOUT);
}

static DWORD cancel(HANDLE port, DWORD id) {
    DWORD context[8] = {0};
    context[5] = id;
    return NtAlpcCancelMessage(port, 0, context);
}

void mainCRTStartup(void) {
    void* dll = GetModuleHandleA("ntdll.dll");
#define LOAD(fn) CHECK((fn = GetProcAddress(dll, #fn)) != 0)
    LOAD(NtAlpcCreatePort);
    LOAD(NtAlpcConnectPort);
    LOAD(NtAlpcAcceptConnectPort);
    LOAD(NtAlpcSendWaitReceivePort);
    LOAD(NtAlpcCreatePortSection);
    LOAD(NtAlpcCreateSectionView);
    LOAD(NtAlpcDeleteSectionView);
    LOAD(NtAlpcDeletePortSection);
    LOAD(AlpcInitializeMessageAttribute);
    LOAD(AlpcGetMessageAttribute);
    LOAD(NtQueryObject);
    LOAD(NtCreateIoCompletion);
    LOAD(NtRemoveIoCompletion);
    LOAD(NtAlpcSetInformation);
    LOAD(NtAlpcCancelMessage);
    WORD flag[2];
    if (GetEnvironmentVariableW(L"NTEMU_ALPC_ASYNC_CHILD", flag, 2)) child();
    Object object = {sizeof(Object), 0, &name, 0x40, 0, 0};
    HANDLE listener, port;
    CHECK(!NtAlpcCreatePort(&listener, &object, &limits));
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    char app[600], cmd[600];
    test_sibling(app, sizeof(app), "alpc_async.exe");
    test_copy(cmd, app);
    CHECK(SetEnvironmentVariableW(L"NTEMU_ALPC_ASYNC_CHILD", L"1"));
    CHECK(CreateProcessA(app, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    Message msg;
    receive(listener, &msg, 0);
    CHECK(msg.value == 11 && msg.header.id && msg.header.pid == pi.dwProcessId);
    msg.value = 12;
    CHECK(!NtAlpcAcceptConnectPort(&port, listener, 0, 0, &limits, 0, &msg, 0, 1));

    // A fresh RELEASE_MESSAGE has no outstanding transaction to reply to.
    Message notice = {{8, sizeof(Message), 0x4000}, 19};
    CHECK(!NtAlpcSendWaitReceivePort(port, RELEASE_MESSAGE, &notice, 0, 0, 0, 0, 0));
    CHECK(!request(port, 21, 0, &msg, &timeout) && msg.value == 22);
    Message send = {{8, sizeof(Message)}, 31};
    ULONG_PTR size = sizeof(Header);
    CHECK(NtAlpcSendWaitReceivePort(port, SYNC_REQUEST, &send, 0, &msg, &size, 0, &timeout) == 0xc0000023);
    CHECK(size == sizeof(Message));
    receive(port, &msg, 0);
    CHECK(msg.value == 32 && msg.header.id == send.header.id);

    DWORD first = submit(port, 41);
    HANDLE queue;
    CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 0));
    struct { ULONG_PTR key; HANDLE queue; } info = {123, queue};
    CHECK(!NtAlpcSetInformation(port, 2, &info, sizeof(info)));
    completion(queue, 0);
    DWORD second = submit(port, 51);
    CHECK(first != second);
    completion(queue, second);
    completion(queue, first);
    CHECK(cancel(port, second) == INVALID_MESSAGE);
    receive(port, &msg, 0);
    CHECK(msg.header.id == second && msg.value == 52);
    receive(port, &msg, 0);
    CHECK(msg.header.id == first && msg.value == 42);
    // RPCRT4 acknowledges a consumed reply with empty attributes. The
    // peer must receive the next real request, not a copy of this reply.
    Attrs consumed = {0};
    CHECK(!NtAlpcSendWaitReceivePort(port, 0, &msg, &consumed, 0, 0, 0, 0));
    CHECK(msg.header.id == first);

    HANDLE a = CreateEventA(0, 1, 0, 0), b = CreateEventA(0, 1, 0, 0);
    CHECK(a && b);
    first = send_event(port, a, 81);
    second = send_event(port, b, 91);
    CHECK(first != second);
    completion(queue, second);
    completion(queue, first);
    HANDLE y = receive_event(port, &msg, 92, second);
    HANDLE x = receive_event(port, &msg, 82, first);
    CHECK(SetEvent(y) && !WaitForSingleObject(b, 0) && WaitForSingleObject(a, 0) == WAIT_TIMEOUT);
    CHECK(SetEvent(x) && !WaitForSingleObject(a, 0));
    CHECK(CloseHandle(x) && CloseHandle(y) && CloseHandle(a) && CloseHandle(b));

    HANDLE gate = CreateEventA(0, 1, 0, 0);
    CHECK(gate);
    counts(gate, 1);
    DWORD late = send_event(port, gate, 101);
    completion(queue, late);
    DWORD status = cancel(port, late);
    if (status) {
        CHECK(status == INVALID_MESSAGE);
        CHECK(CloseHandle(receive_event(port, &msg, 102, late)));
    }
    // A synchronous round trip fences the peer's CloseHandle after sending.
    CHECK(!request(port, 131, 0, &msg, &timeout) && msg.value == 132);
    counts(gate, 1);
    DWORD race = submit(port, 61);
    DWORD s = cancel(port, race);
    if (s) {
        CHECK(s == INVALID_MESSAGE);
        completion(queue, race);
        receive(port, &msg, 0);
        CHECK(msg.header.id == race);
    }
    // Leave one reply for receive after peer death and one for port rundown.
    submit(port, 141);
    DWORD queued = send_event(port, gate, 111);
    completion(queue, queued);
    DWORD abandoned = send_event(port, gate, 121);
    completion(queue, abandoned);
    CHECK(request(port, 71, 0, &msg, &timeout) == PORT_DISCONNECTED);
    completion(queue, 0);
    CloseHandle(queue);
    DWORD code;
    CHECK(!WaitForSingleObject(pi.hProcess, 5000) && GetExitCodeProcess(pi.hProcess, &code) && code == 17);
    CloseHandle(pi.hThread);
    HANDLE delivered = receive_event(port, &msg, 112, queued);
    CHECK(SetEvent(delivered) && !WaitForSingleObject(gate, 0));
    CHECK(CloseHandle(delivered));
    CloseHandle(pi.hProcess);
    CloseHandle(port);
    CloseHandle(listener);
    counts(gate, 1);
    CHECK(CloseHandle(gate));
    test_out("alpc async ok\n");
    ExitProcess(0);
}
