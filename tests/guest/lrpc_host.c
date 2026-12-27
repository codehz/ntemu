#include "win.h"
#define CHECK(x) do { if (!(x)) test_fail("lrpc host: " #x "\n", __LINE__); } while (0)
typedef struct { WORD len, cap; WORD* buf; } Unicode;
__declspec(dllimport) DWORD NtConnectPort(HANDLE*, Unicode*, void*, void*, void*, DWORD*, void*, DWORD*);
__declspec(dllimport) DWORD NtRequestWaitReplyPort(HANDLE, void*, void*);
__declspec(dllimport) DWORD NtAlpcConnectPort(HANDLE*, Unicode*, void*, void*, DWORD, void*, void*, void*, void*, void*, void*);
static WORD path[] = L"\\RPC Control\\ntsvcs";
static Unicode name = {sizeof(path)-2, sizeof(path), path};
static DWORD reply[14336];
static HANDLE bind_port(void) {
    HANDLE h;
    DWORD msg[28] = {72 | (112 << 16)};
    msg[10] = 1;
    msg[13] = 0x367abb81;
    msg[14] = 0x35f19844;
    msg[15] = 0xf09832ad;
    msg[16] = 0x03100038;
    msg[17] = 2;
    msg[18] = 1;
    CHECK(!NtConnectPort(&h, &name, 0, 0, 0, 0, 0, 0));
    CHECK(!NtRequestWaitReplyPort(h, msg, reply) && reply[18] == 1);
    return h;
}
void mainCRTStartup(void) {
    HANDLE trigger;
    CHECK(!NtAlpcConnectPort(&trigger, &name, 0, 0, 0x20000, 0, 0, 0, 0, 0, 0));
    HANDLE a = bind_port(), b = bind_port();
    DWORD msg[31] = {72 | (112 << 16)};
    msg[13] = 42;
    msg[15] = 64;
    msg[27] = 1;
    CHECK(!NtRequestWaitReplyPort(a, msg, reply));
    CHECK(reply[10] == 3 && reply[13] == 42 && reply[17] && !reply[21]);
    msg[0] = 84 | (124 << 16);
    msg[15] = 0;
    for (int i = 0; i < 5; ++i) msg[26+i] = reply[16+i];
    CHECK(!NtRequestWaitReplyPort(b, msg, reply) && reply[21] == 6);
    CHECK(!NtRequestWaitReplyPort(a, msg, reply) && !reply[21]);
    CHECK(!NtRequestWaitReplyPort(a, msg, reply) && reply[21] == 6);
    test_out("lrpc host ok\n");
    ExitProcess(0);
}
