#include "win.h"

typedef ULONG_PTR Socket;
typedef struct { WORD family, port; DWORD flow; BYTE ip[16]; DWORD scope; } Address;
typedef struct { DWORD size; char* data; } Buffer;
typedef struct { ULONG_PTR status, bytes, offset; HANDLE event; } Overlapped;
#define WS __declspec(dllimport)
WS int WSAStartup(WORD, void*);
WS int WSACleanup(void);
WS int WSAGetLastError(void);
WS Socket socket(int, int, int);
WS int bind(Socket, Address*, int);
WS int getsockname(Socket, Address*, int*);
WS int getpeername(Socket, Address*, int*);
WS int sendto(Socket, const char*, int, int, Address*, int);
WS int WSARecvFrom(Socket, Buffer*, DWORD, DWORD*, DWORD*, Address*, int*, Overlapped*, void*);
WS int closesocket(Socket);
WS int listen(Socket, int);
WS int connect(Socket, Address*, int);
WS Socket accept(Socket, Address*, int*);
WS int send(Socket, const char*, int, int);
WS int recv(Socket, char*, int, int);
static void fail(char* msg) { test_fail(msg, WSAGetLastError() | 1); }
static int loopback(Address* a, int len) {
    for (int i = 0; i < 15; i++) if (a->ip[i]) return 0;
    return len == 28 && a->family == 23 && a->ip[15] == 1 && !a->scope && a->port;
}
void mainCRTStartup(void) {
    ULONG_PTR data[64];
    if (WSAStartup(0x202, data)) fail("startup\n");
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
