#include "win.h"

typedef struct { WORD len, cap; WORD* buf; } Unicode;
typedef struct { DWORD size; HANDLE root; Unicode* name; DWORD flags; void *sd, *qos; } Attr;
typedef struct { DWORD size, level; BYTE tracking, effective; } Qos;
typedef struct {
    WORD data, total, type, offset;
    ULONG_PTR pid, tid;
    DWORD id;
    ULONG_PTR view;
} Header;
typedef struct { Header h; ULONG_PTR value; } Message;
_Static_assert(sizeof(Header) == 40, "x64 PORT_MESSAGE");

#define NT __declspec(dllimport) DWORD
NT NtCreatePort(HANDLE*, Attr*, DWORD, DWORD, DWORD);
NT NtConnectPort(HANDLE*, Unicode*, Qos*, void*, void*, DWORD*, void*, DWORD*);
NT NtListenPort(HANDLE, Message*);
NT NtAcceptConnectPort(HANDLE*, void*, Message*, BYTE, void*, void*);
NT NtCompleteConnectPort(HANDLE);
NT NtRequestWaitReplyPort(HANDLE, Message*, Message*);
NT NtReplyWaitReceivePort(HANDLE, void**, Message*, Message*);
NT NtReplyPort(HANDLE, Message*);
NT NtCreateSection(HANDLE*, DWORD, void*, ULONG_PTR*, DWORD, DWORD, HANDLE);

typedef struct { DWORD length; HANDLE section; DWORD offset; ULONG_PTR size; void* base; void* remote_base; } PortView;
typedef struct { DWORD length; ULONG_PTR size; void* base; } RemoteView;
_Static_assert(sizeof(PortView) == 0x30, "PORT_VIEW");
_Static_assert(sizeof(RemoteView) == 0x18, "REMOTE_PORT_VIEW");

#define CHECK(x) do { if (!(x)) test_fail("lpc failed\n", __LINE__); } while (0)
#define PORT_NAME L"\\BaseNamedObjects\\ntemu-lpc"
static HANDLE port;

static DWORD __stdcall request(void* arg) {
    ULONG_PTR value = (ULONG_PTR)arg;
    Message msg = {{sizeof(value), sizeof(Message)}, value}, reply;
    DWORD status = NtRequestWaitReplyPort(port, &msg, &reply);
    if (value == 99) {
        CHECK(status == 0xc0000037 || status == 0xc0000253); // PORT_DISCONNECTED or LPC_REPLY_LOST
    } else {
        CHECK(!status && reply.h.type == 2 && reply.h.data == sizeof(value));
        CHECK(reply.value == value * 17 + 3);
    }
    return 0;
}

static HANDLE start(ULONG_PTR value) {
    HANDLE thread = CreateThread(0, 0, request, (void*)value, 0, 0);
    CHECK(thread);
    return thread;
}

static void join(HANDLE thread) {
    CHECK(!WaitForSingleObject(thread, 5000));
    CHECK(CloseHandle(thread));
}

static void receive(Message* msg) {
    CHECK(!NtReplyWaitReceivePort(port, 0, 0, msg));
    CHECK(msg->h.type == 1 && msg->h.id && msg->h.data == sizeof(msg->value));
}

static void exchange(BOOL child) {
    Message incoming[2];
    HANDLE threads[2];
    // The parent holds both child requests until its own pair has been issued.
    // The child cannot answer either until it has received both of those.
    for (int phase = 0; phase < 2; ++phase) {
        for (int i = 0; i < 2; ++i) {
            if (phase == !child) threads[i] = start((child ? 10 : 20) + i);
            else receive(&incoming[i]);
        }
    }
    CHECK(incoming[0].h.id != incoming[1].h.id);
    ULONG_PTR base = child ? 20 : 10;
    CHECK((incoming[0].value == base && incoming[1].value == base + 1) ||
          (incoming[1].value == base && incoming[0].value == base + 1));
    for (int i = 1; i >= 0; --i) {
        incoming[i].value = incoming[i].value * 17 + 3;
        CHECK(!NtReplyPort(port, &incoming[i]));
    }
    join(threads[0]);
    join(threads[1]);
}

static void view_sync(BOOL child, void* client_base, void* server_base) {
    // The child writes the client section, then a zero-length request
    // synchronizes; the parent checks the value, replies, and the child
    // checks the server section it was already given.
    if (child) {
        *(ULONG_PTR*)client_base = 0x12345678;
        Message req = {{0, sizeof(Message)}}, reply;
        CHECK(!NtRequestWaitReplyPort(port, &req, &reply));
        CHECK(*(ULONG_PTR*)server_base == 0x9abcdef0);
    } else {
        CHECK(*(ULONG_PTR*)server_base == 0x9abcdef0);
        Message incoming;
        CHECK(!NtReplyWaitReceivePort(port, 0, 0, &incoming));
        CHECK(incoming.h.type == 1 && incoming.h.id);
        CHECK(*(ULONG_PTR*)client_base == 0x12345678);
        CHECK(!NtReplyPort(port, &incoming));
    }
}

void mainCRTStartup(void) {
    Unicode name = {sizeof(PORT_NAME) - 2, sizeof(PORT_NAME), PORT_NAME};
    WORD env[4];
    Message msg;
    HANDLE client_section = 0;
    ULONG_PTR length = 0x1000;
    if (GetEnvironmentVariableW(L"NTEMU_LPC_CHILD", env, 4)) {
        Qos qos = {sizeof(Qos), 2, 0, 0};
        PortView cv = {sizeof(cv), 0, 0, 0x1000, 0, 0};
        RemoteView sv = {sizeof(sv), 0x1000, 0};
        CHECK(!NtCreateSection(&client_section, 6, 0, &length, 4, 0x8000000, 0));
        cv.section = client_section;
        CHECK(!NtConnectPort(&port, &name, &qos, &cv, &sv, 0, 0, 0));
        CHECK(cv.base && cv.remote_base && sv.base && sv.size == 0x1000);
        view_sync(1, cv.base, sv.base);
        exchange(1);
        receive(&msg);
        CHECK(msg.value == 99);
        ExitProcess(0); // Leave the request unanswered and the endpoint open.
    }
    HANDLE listener;
    Attr attr = {sizeof(Attr), 0, &name, 0, 0, 0};
    CHECK(!NtCreatePort(&listener, &attr, 0, sizeof(Message), 0));
    char cmd[600];
    test_sibling(cmd, sizeof(cmd), "lpc.exe");
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    CHECK(SetEnvironmentVariableW(L"NTEMU_LPC_CHILD", L"1"));
    CHECK(CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(!NtListenPort(listener, &msg));
    PortView server_view = {sizeof(server_view), 0, 0, 0x1000, 0, 0};
    RemoteView client_view = {sizeof(client_view), 0, 0};
    HANDLE server_section;
    CHECK(!NtCreateSection(&server_section, 6, 0, &length, 4, 0x8000000, 0));
    server_view.section = server_section;
    CHECK(!NtAcceptConnectPort(&port, 0, &msg, 1, &server_view, &client_view));
    CHECK(server_view.base && client_view.base && client_view.size == 0x1000);
    CHECK(!NtCompleteConnectPort(port));
    *(ULONG_PTR*)server_view.base = 0x9abcdef0;
    view_sync(0, client_view.base, server_view.base);
    exchange(0);
    HANDLE blocked = start(99);
    DWORD code;
    CHECK(!WaitForSingleObject(pi.hProcess, 5000));
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && !code);
    join(blocked);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
    CHECK(CloseHandle(port) && CloseHandle(listener));
    test_out("lpc ok\n");
    ExitProcess(0);
}
