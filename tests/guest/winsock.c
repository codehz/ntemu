#include "win.h"

typedef ULONG_PTR Socket;
typedef struct { WORD family, port; DWORD address; BYTE pad[8]; } Addr;
#define WS __declspec(dllimport)
WS int WSAStartup(WORD, void*);
WS int WSACleanup(void);
WS int WSAGetLastError(void);
WS Socket socket(int, int, int);
WS int bind(Socket, const Addr*, int);
WS int getsockname(Socket, Addr*, int*);
WS int sendto(Socket, const char*, int, int, const Addr*, int);
WS int recvfrom(Socket, char*, int, int, Addr*, int*);
WS int closesocket(Socket);
static void fail(char* msg) { test_fail(msg, WSAGetLastError() | 1); }

void mainCRTStartup(void) {
    ULONG_PTR data[64];
    int rc = WSAStartup(0x202, data);
    if (rc) test_fail("startup\n", rc);
    Socket a = socket(2, 2, 17), b = socket(2, 2, 17);
    if (a == (Socket)-1 || b == (Socket)-1) fail("socket\n");
    Addr local = {2, 0, 0x0100007f}, peer;
    int size = sizeof(local);
    if (bind(a, &local, size) || bind(b, &local, size)) fail("bind\n");
    if (getsockname(a, &local, &size) || !local.port || size != 16) fail("name\n");
    if (sendto(b, "udp", 3, 0, &local, size) != 3) fail("send\n");
    char buf[8];
    if (recvfrom(a, buf, 8, 0, &peer, &size) != 3 || peer.address != local.address || !peer.port ||
        buf[0] != 'u' || buf[1] != 'd' || buf[2] != 'p') fail("receive\n");
    if (closesocket(a) || closesocket(b) || WSACleanup()) fail("close\n");
    test_out("winsock ok\n");
    ExitProcess(0);
}
