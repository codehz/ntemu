#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("csr: " #x "\n", __LINE__); } while (0)

typedef struct { WORD len, cap; WORD* buf; } Unicode;
typedef struct { DWORD size, level; BYTE tracking, effective; } Qos;
typedef struct {
    WORD data, total, type, offset;
    ULONG_PTR pid, tid;
    DWORD id;
    ULONG_PTR view;
} Header;
typedef struct {
    ULONG_PTR version;
    const BYTE* server;
    BYTE rest[0x238];
} UserConnect;
typedef struct {
    Header h;
    void* capture;
    DWORD api, status;
    ULONG_PTR reserved;
    DWORD index;
    UserConnect* info;
    DWORD size;
} Message;
_Static_assert(sizeof(Header) == 0x28 && sizeof(UserConnect) == 0x248, "x64 PORT_MESSAGE and USERCONNECT");
_Static_assert(__builtin_offsetof(Message, api) == 0x30 && __builtin_offsetof(Message, index) == 0x40 &&
               __builtin_offsetof(Message, info) == 0x48 && sizeof(Message) == 0x58, "x64 CSR ClientConnect");

__declspec(dllimport) DWORD NtConnectPort(HANDLE*, Unicode*, Qos*, void*, void*, DWORD*, void*, DWORD*);
__declspec(dllimport) DWORD NtAlpcSendWaitReceivePort(HANDLE, DWORD, Message*, void*, Message*, ULONG_PTR*, void*, void*);
__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) const WORD* GetCommandLineW(void);
__declspec(dllimport) HANDLE OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) DWORD GetProcessId(HANDLE);
__declspec(dllimport) DWORD GetCurrentProcessId(void);
__declspec(dllimport) BOOL SetProcessShutdownParameters(DWORD, DWORD);
__declspec(dllimport) BOOL GetProcessShutdownParameters(DWORD*, DWORD*);

static HANDLE port;
static UserConnect user;
static Message request = {{sizeof(Message) - sizeof(Header), sizeof(Message)}, 0, 0, ~0u, 0, 3, &user, sizeof(user)};
static Message reply;

static DWORD send(ULONG_PTR* capacity) {
    test_zero(&reply, sizeof(reply));
    return NtAlpcSendWaitReceivePort(port, 0, &request, 0, &reply, capacity, 0, 0);
}

static void check_reply(DWORD expected) {
    ULONG_PTR capacity = sizeof(reply);
    CHECK(send(&capacity) == 0);
    CHECK(reply.h.type == 2 && reply.h.total == sizeof(reply));
    CHECK(reply.api == request.api && reply.status == expected);
}

void mainCRTStartup(void) {
    static WORD path[] = L"\\Sessions\\1\\Windows\\ApiPort";
    Unicode name = {sizeof(path) - 2, sizeof(path), path};
    Qos qos = {sizeof(qos), 2};
    ULONG_PTR connection[6] = {0};
    DWORD size = 8, maximum = 0;
    CHECK(NtConnectPort(&port, &name, &qos, 0, 0, &maximum, connection, &size) == 0xc0000004);
    size = sizeof(connection);
    CHECK(!NtConnectPort(&port, &name, &qos, 0, 0, &maximum, connection, &size));
    CHECK(port && maximum >= sizeof(request) && connection[0] && connection[1] && connection[5]);
    HANDLE host = OpenProcess(0x101000, 0, (DWORD)connection[5]);
    CHECK(host && GetProcessId(host) == connection[5] && connection[5] != GetCurrentProcessId());
    CHECK(WaitForSingleObject(host, 0) == 258);
    CHECK(CloseHandle(host));

    check_reply(0);
    request.capture = (void*)1;
    check_reply(0xc0000005);
    request.capture = 0;
    request.index = 0xffff;
    check_reply(0xc00000bb);
    request.index = 3;
    CHECK(user.server);
    // SERVERINFO's ANSI-to-OEM table is an identity map for CP936.
    for (unsigned i = 0; i < 256; ++i) CHECK(user.server[0x664 + i] == i);
    CHECK(LoadLibraryW(L"user32.dll"));

    const WORD* cmd = GetCommandLineW();
    while (*cmd && !(cmd[0] == ' ' && cmd[1] == 'h' && cmd[2] == 'o' && cmd[3] == 'l' &&
                     cmd[4] == 'd' && !cmd[5])) ++cmd;
    if (*cmd) {
        BYTE byte;
        DWORD count;
        test_out("csr ready\n");
        // One instance also hosts the services session's CSR. Identify the
        // desktop server from this connection, not host process ordering.
        DWORD csr_pid = (DWORD)connection[5];
        CHECK(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &csr_pid, sizeof(csr_pid), &count, 0) && count == sizeof(csr_pid));
        CHECK(ReadFile(GetStdHandle((DWORD)-10), &byte, 1, &count, 0) && count == 1);
        if (byte == 'r') {
            ULONG_PTR capacity = sizeof(reply);
            CHECK(send(&capacity) == 0xc0000037); // STATUS_PORT_DISCONNECTED
            CHECK(CloseHandle(port));
            ULONG_PTR old = connection[5];
            CHECK(!NtConnectPort(&port, &name, &qos, 0, 0, &maximum, connection, &size));
            CHECK(connection[5] && connection[5] != old);
            check_reply(0);
            CHECK(CloseHandle(port));
        }
        ExitProcess(0);
    }

    ULONG_PTR capacity = sizeof(reply);
    request.h.total = sizeof(Header);
    request.h.data = 0;
    CHECK(send(&capacity) == 0xc000000d); // INVALID_PARAMETER
    request.h.total = sizeof(request);
    request.h.data = sizeof(request) - sizeof(Header);

    request.h.data--;
    CHECK(send(&capacity) == 0xc000000d);
    request.h.data++;
    user.server = 0;
    capacity = sizeof(reply) - 1;
    CHECK(send(&capacity) == 0xc0000023); // BUFFER_TOO_SMALL
    CHECK(capacity == sizeof(reply));
    CHECK(!user.server);

    request.info = (UserConnect*)1;
    check_reply(0xc0000005); // ACCESS_VIOLATION
    request.info = &user;
    DWORD level, flags;
    CHECK(GetProcessShutdownParameters(&level, &flags) && level == 0x280 && !flags);
    CHECK(SetProcessShutdownParameters(0x1e0, 1));
    request.api = 0x1000c;
    check_reply(0xc0000004); // malformed setter must not overwrite process state
    request.api = 0x1000d;
    check_reply(0xc0000004);
    CHECK(GetProcessShutdownParameters(&level, &flags) && level == 0x1e0 && flags == 1);
    CHECK(SetProcessShutdownParameters(0x280, 0));
    CHECK(GetProcessShutdownParameters(&level, &flags) && level == 0x280 && !flags);
    request.api = 0x7fff1234;
    check_reply(0xc00000bb); // NOT_SUPPORTED
    CHECK(CloseHandle(port));
    test_out("csr ok\n");
    ExitProcess(0);
}
