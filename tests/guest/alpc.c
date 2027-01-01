#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("alpc: " #x "\n", __LINE__); } while (0)
#define VIEW_ATTR 0x40000000u
#define HANDLE_ATTR 0x10000000u
#define SYNC_REQUEST 0x20000u
#define REPLY 1u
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
_Static_assert(sizeof(Header) == 40 && sizeof(PortAttrs) == 72, "ALPC x64 ABI");

#define API(name, ...) static DWORD (__stdcall *name)(__VA_ARGS__)
API(NtAlpcCreatePort, HANDLE*, Object*, PortAttrs*);
API(NtAlpcConnectPort, HANDLE*, String*, Object*, PortAttrs*, DWORD, void*, Message*, DWORD*, Attrs*, Attrs*, long long*);
API(NtAlpcAcceptConnectPort, HANDLE*, HANDLE, DWORD, Object*, PortAttrs*, void*, Message*, Attrs*, BYTE);
API(NtAlpcSendWaitReceivePort, HANDLE, DWORD, Message*, Attrs*, Message*, ULONG_PTR*, Attrs*, long long*);
API(NtAlpcQueryInformationMessage, HANDLE, Message*, DWORD, void*, DWORD, DWORD*);
API(NtAlpcCreatePortSection, HANDLE, DWORD, HANDLE, ULONG_PTR, HANDLE*, ULONG_PTR*);
API(NtAlpcCreateSectionView, HANDLE, DWORD, View*);
API(NtAlpcDeleteSectionView, HANDLE, DWORD, volatile void*);
API(NtAlpcDeletePortSection, HANDLE, DWORD, HANDLE);
API(NtAlpcDisconnectPort, HANDLE, DWORD);
API(AlpcInitializeMessageAttribute, DWORD, Attrs*, ULONG_PTR, ULONG_PTR*);
static void* (__stdcall *AlpcGetMessageAttribute)(Attrs*, DWORD);

static WORD path[] = L"\\RPC Control\\ntemu-alpc-test";
static String name = {sizeof(path) - 2, sizeof(path), path};
static PortAttrs limits = {.flags = 0x20000, .qos_length = 12, .impersonation = 2,
                           .max_message = 512, .section = 65536, .view = 65536, .total = 65536, .types = ~0u};
static long long timeout = -50000000;

static void init_attrs(Attrs* a) {
    ULONG_PTR needed;
    test_zero(a, sizeof(*a));
    CHECK(!AlpcInitializeMessageAttribute(VIEW_ATTR | HANDLE_ATTR, a, sizeof(*a), &needed));
}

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

    Attrs attrs;
    init_attrs(&attrs);
    receive(port, &msg, &attrs);
    CHECK(msg.value == 21 && attrs.valid == (VIEW_ATTR | HANDLE_ATTR));
    View* view = AlpcGetMessageAttribute(&attrs, VIEW_ATTR);
    HandleAttr* event = AlpcGetMessageAttribute(&attrs, HANDLE_ATTR);
    CHECK(view && view->base && view->size >= 4096 && view->base[1000] == 41);
    CHECK(event && event->handle && WaitForSingleObject(event->handle, 0) == WAIT_TIMEOUT);
    DWORD info[5] = {0}, length;
    CHECK(!NtAlpcQueryInformationMessage(port, &msg, 3, info, sizeof(info), &length));
    CHECK(length == sizeof(info) && info[2] == (ULONG_PTR)event->handle && info[3] == 0x10 && info[4] == event->access);
    info[0] = 1;
    CHECK(NtAlpcQueryInformationMessage(port, &msg, 3, info, sizeof(info), 0) == 0xc000000d);
    view->base[1000] = 42;
    CHECK(!NtAlpcDeleteSectionView(port, 0, view->base));
    reply(port, &msg, 22);

    // The sender signals only after its next request has timed out and been cancelled.
    CHECK(!WaitForSingleObject(event->handle, 5000));
    CHECK(CloseHandle(event->handle));
    receive(port, &msg, 0);
    CHECK(msg.value == 41);
    reply(port, &msg, 42);
    receive(port, &msg, 0);
    CHECK(msg.value == 51);
    CHECK(!NtAlpcDisconnectPort(port, 0));
    CHECK(CloseHandle(port));
    ExitProcess(0);
}

void mainCRTStartup(void) {
    void* dll = GetModuleHandleA("ntdll.dll");
#define LOAD(fn) CHECK((fn = GetProcAddress(dll, #fn)) != 0)
    LOAD(NtAlpcCreatePort);
    LOAD(NtAlpcConnectPort);
    LOAD(NtAlpcAcceptConnectPort);
    LOAD(NtAlpcSendWaitReceivePort);
    LOAD(NtAlpcQueryInformationMessage);
    LOAD(NtAlpcCreatePortSection);
    LOAD(NtAlpcCreateSectionView);
    LOAD(NtAlpcDeleteSectionView);
    LOAD(NtAlpcDeletePortSection);
    LOAD(NtAlpcDisconnectPort);
    LOAD(AlpcInitializeMessageAttribute);
    LOAD(AlpcGetMessageAttribute);

    WORD flag[2];
    if (GetEnvironmentVariableW(L"NTEMU_ALPC_CHILD", flag, 2)) child();
    Object object = {sizeof(Object), 0, &name, 0x40, 0, 0};
    HANDLE listener, port;
    CHECK(!NtAlpcCreatePort(&listener, &object, &limits));
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    char app[600], cmd[600];
    test_sibling(app, sizeof(app), "alpc.exe");
    test_copy(cmd, app);
    CHECK(SetEnvironmentVariableW(L"NTEMU_ALPC_CHILD", L"1"));
    CHECK(CreateProcessA(app, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    Message msg;
    receive(listener, &msg, 0);
    CHECK(msg.value == 11 && msg.header.id && msg.header.pid == pi.dwProcessId);
    msg.value = 12;
    CHECK(!NtAlpcAcceptConnectPort(&port, listener, 0, 0, &limits, 0, &msg, 0, 1));

    HANDLE gate = CreateEventA(0, 1, 0, 0);
    CHECK(gate);
    Attrs attrs;
    init_attrs(&attrs);
    HandleAttr* event = AlpcGetMessageAttribute(&attrs, HANDLE_ATTR);
    View* view = AlpcGetMessageAttribute(&attrs, VIEW_ATTR);
    CHECK(event && view);
    event->flags = 0x10000; // ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS
    event->handle = gate;
    ULONG_PTR actual;
    CHECK(!NtAlpcCreatePortSection(port, 0, 0, 65536, &view->section, &actual));
    view->size = 65536;
    CHECK(!NtAlpcCreateSectionView(port, 0, view));
    view->base[1000] = 41;
    attrs.valid = VIEW_ATTR | HANDLE_ATTR;
    CHECK(!request(port, 21, &attrs, &msg, &timeout));
    CHECK(msg.value == 22 && view->base[1000] == 42);
    CHECK(!NtAlpcDeleteSectionView(port, 0, view->base));
    CHECK(!NtAlpcDeletePortSection(port, 0, view->section));

    long long brief = -200000;
    CHECK(request(port, 31, 0, &msg, &brief) == WAIT_TIMEOUT);
    CHECK(SetEvent(gate));
    CHECK(CloseHandle(gate));
    // On a second request RPCRT4 can supply inline QoS instead of a
    // previously created context. Bad handles still fail before delivery.
    DWORD qos[] = {12, 1, 0};
    Attrs security = {0x80000000u, 0x80000000u, {0, (ULONG_PTR)qos, 0x12345}};
    CHECK(request(port, 41, &security, &msg, &timeout) == 0xc0000008);
    security.storage[2] = (ULONG_PTR)-2;
    qos[1] = 4;
    CHECK(request(port, 41, &security, &msg, &timeout) == 0xc000000d);
    qos[1] = 1;
    CHECK(!request(port, 41, &security, &msg, &timeout) && msg.value == 42);
    CHECK(request(port, 51, 0, &msg, &timeout) == PORT_DISCONNECTED);
    DWORD code;
    CHECK(!WaitForSingleObject(pi.hProcess, 5000) && GetExitCodeProcess(pi.hProcess, &code) && !code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(port);
    CloseHandle(listener);
    test_out("alpc ok\n");
    ExitProcess(0);
}
