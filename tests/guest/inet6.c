#include "winsock.h"

typedef struct { WORD family, port; DWORD flow; BYTE ip[16]; DWORD scope; } Address;
WS int bind(Socket, Address*, int);
WS int getsockname(Socket, Address*, int*);
WS int getpeername(Socket, Address*, int*);
WS int sendto(Socket, const char*, int, int, Address*, int);
WS int WSARecvFrom(Socket, Buffer*, DWORD, DWORD*, DWORD*, Address*, int*, Overlapped*, void*);
WS int connect(Socket, Address*, int);
WS Socket accept(Socket, Address*, int*);
WS int setsockopt(Socket, int, int, const char*, int);
WS int WSAIoctl(Socket, DWORD, void*, DWORD, void*, DWORD, DWORD*, void*, void*);
static void fail(char* msg) { test_fail(msg, WSAGetLastError() | 1); }
static int loopback(Address* a, int len) {
    for (int i = 0; i < 15; i++) if (a->ip[i]) return 0;
    return len == 28 && a->family == 23 && a->ip[15] == 1 && !a->scope && a->port;
}
static void dual_stack(void) {
    Socket server = socket(23, 1, 6), client = socket(2, 1, 6);
    Address addr = {23};
    int off = 0, size = sizeof(addr);
    if (setsockopt(server, 41, 27, (const char*)&off, sizeof(off)) || bind(server, &addr, size) ||
        getsockname(server, &addr, &size) || !addr.port || addr.ip[15] || listen(server, 1)) fail("dual bind\n");
    Address v4 = {2, addr.port, 0x0100007f};
    if (connect(client, &v4, 16)) fail("v4 to dual listener\n");
    Socket peer = accept(server, &addr, &size);
    if (peer == (Socket)-1 || addr.family != 23 || addr.ip[10] != 255 || addr.ip[11] != 255 ||
        addr.ip[12] != 127 || addr.ip[15] != 1) fail("mapped peer\n");
    closesocket(peer);
    closesocket(client);
    closesocket(server);
}

static void sort_addresses(void) {
    Socket s = socket(23, 1, 6);
    Address mapped = {23}, local = {23}, second = {23};
    mapped.ip[10] = mapped.ip[11] = second.ip[10] = second.ip[11] = 255;
    mapped.ip[12] = second.ip[12] = 127;
    local.ip[15] = mapped.ip[15] = 1;
    second.ip[15] = 2;
    struct { DWORD count; struct { Address* addr; int len; } entry[3]; } list = {
        3, {{&mapped, 28}, {&local, 28}, {&second, 28}}
    };
    DWORD n;
    if (WSAIoctl(s, 0xc8000019, &list, sizeof(list), &list, sizeof(list), &n, 0, 0) ||
        list.count != 3 || list.entry[0].addr != &local || list.entry[1].addr != &mapped ||
        list.entry[2].addr != &second) fail("address sort\n");
    list.count = 4;
    if (!WSAIoctl(s, 0xc8000019, &list, sizeof(list), &list, sizeof(list), &n, 0, 0) ||
        WSAGetLastError() != 10022) fail("truncated address list\n");
    closesocket(s);
}

void mainCRTStartup(void) {
    ULONG_PTR data[64];
    if (WSAStartup(0x202, data)) fail("startup\n");
    dual_stack();
    sort_addresses();
    for (int tcp = 0; tcp <= 1; ++tcp) {
        Address local = {23}, remote;
        local.ip[15] = 1;
        int size = sizeof(local);
        Socket a = socket(23, tcp ? 1 : 2, tcp ? 6 : 17), b = socket(23, tcp ? 1 : 2, tcp ? 6 : 17);
        if (a == (Socket)-1 || b == (Socket)-1) fail("v6 socket\n");
        if (bind(a, &local, size) || bind(b, &local, size)) fail("v6 bind\n");
        if (getsockname(a, &local, &size) || !loopback(&local, size)) fail("v6 local\n");
        char ch = 0;
        if (tcp) {
            if (listen(a, 2) || connect(b, &local, size)) fail("v6 connect\n");
            Socket peer = accept(a, &remote, &size);
            if (peer == (Socket)-1 || !loopback(&remote, size)) fail("v6 accept\n");
            if (getpeername(b, &remote, &size) || !loopback(&remote, size) || remote.port != local.port)
                fail("v6 peer\n");
            if (send(b, "t", 1, 0) != 1 || recv(peer, &ch, 1, 0) != 1 || ch != 't') fail("v6 stream\n");
            closesocket(peer);
        } else {
            Overlapped ov = {0};
            ov.event = CreateEventA(0, 1, 0, 0);
            Buffer buf = {1, &ch};
            DWORD flags = 0, n;
            if (WSARecvFrom(a, &buf, 1, &n, &flags, &remote, &size, &ov, 0) != -1 || WSAGetLastError() != 997)
                fail("v6 pending\n");
            if (sendto(b, "d", 1, 0, &local, 28) != 1 || WaitForSingleObject(ov.event, 2000) || ov.status ||
                ov.bytes != 1 || ch != 'd' || !loopback(&remote, size)) fail("v6 datagram\n");
            CloseHandle(ov.event);
        }
        closesocket(a);
        closesocket(b);
    }
    WSACleanup();
    test_out("inet6 ok\n");
    ExitProcess(0);
}
