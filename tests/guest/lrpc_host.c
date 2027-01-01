#include "win.h"
#define CHECK(x) do { if (!(x)) test_fail("lrpc host: " #x "\n", __LINE__); } while (0)
typedef struct { WORD len, cap; WORD* buf; } Unicode;
__declspec(dllimport) DWORD NtConnectPort(HANDLE*, Unicode*, void*, void*, void*, DWORD*, void*, DWORD*);
__declspec(dllimport) DWORD NtRequestWaitReplyPort(HANDLE, void*, void*);
__declspec(dllimport) DWORD NtAlpcConnectPort(HANDLE*, Unicode*, void*, void*, DWORD, void*, void*, void*, void*, void*, void*);
typedef DWORD (*ConnectEx)(HANDLE*, void*, void*, void*, DWORD, void*, void*, void*, void*, void*, void*);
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
static void dns_query(void) {
    ConnectEx NtAlpcConnectPortEx = (ConnectEx)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAlpcConnectPortEx");
    CHECK(NtAlpcConnectPortEx);
    static WORD dns[] = L"\\RPC Control\\DNSResolver";
    Unicode port = {sizeof(dns)-2, sizeof(dns), dns};
    struct { DWORD size; HANDLE root; Unicode* name; DWORD flags; void *sd, *qos; } attrs = {
        sizeof(attrs), 0, &port, 0x40, 0, 0
    };
    // DNSAPI asks for a single READ_CONTROL | PORT_CONNECT grant to Dnscache.
    DWORD sd[] = {0x80040001, 0, 0, 0, 20, 0x300002, 1, 0x280000, 0x20001,
                  0x601, 0x05000000, 80, 0x333aa847, 0x34726f59, 0x33761ecd, 0x44465ff6, 0x8e5f6dba};
    HANDLE h;
    sd[16] ^= 1;
    CHECK(NtAlpcConnectPortEx(&h, &attrs, 0, 0, 0x20000, sd, 0, 0, 0, 0, 0) == 0xc0000022);
    sd[16] ^= 1;
    static WORD epm[] = L"\\RPC Control\\epmapper";
    Unicode mapper = {sizeof(epm)-2, sizeof(epm), epm};
    attrs.name = &mapper;
    CHECK(NtAlpcConnectPortEx(&h, &attrs, 0, 0, 0x20000, sd, 0, 0, 0, 0, 0) == 0xc0000022);
    attrs.name = &port;
    DWORD qos[20] = {0, 12, 1, 0};
    CHECK(!NtAlpcConnectPortEx(&h, &attrs, 0, qos, 0x20000, sd, 0, 0, 0, 0, 0));
    DWORD bind[28] = {72 | (112 << 16)};
    bind[10] = 1;
    bind[13] = 0x45776b01;
    bind[14] = 0x44855956;
    bind[15] = 0x28f4809f;
    bind[16] = 0x2901d6f7;
    bind[17] = 2;
    bind[18] = 1;
    CHECK(!NtRequestWaitReplyPort(h, bind, reply) && reply[18] == 1);
    DWORD query[27] = {68 | (108 << 16)};
    query[13] = 7;
    query[15] = 1;
    CHECK(!NtRequestWaitReplyPort(h, query, reply));
    DWORD size = reply[0] >> 16;
    CHECK(reply[10] == 3 && reply[13] == 7 && size >= 156 && size <= sizeof(reply));
    // NDR32 reports the allocated adapter capacity, not just the live
    // count. The service can filter entries (e.g. loopback) after allocation.
    CHECK(reply[16] && reply[17] == reply[31] && reply[30] <= reply[31]);
    CHECK(reply[17] <= (size - 156) / 116 && !reply[size / 4 - 1]);
    CloseHandle(h);
}
static HANDLE resolver_port(void) {
    static WORD epm[] = L"\\RPC Control\\epmapper";
    Unicode port = {sizeof(epm)-2, sizeof(epm), epm};
    HANDLE h;
    DWORD bind[28] = {72 | (112 << 16)};
    bind[10] = 1;
    bind[13] = 0xe60c73e6;
    bind[14] = 0x11cf88f9;
    bind[15] = 0x2000f19a;
    bind[16] = 0xf4726eaf;
    bind[17] = 2;
    bind[18] = 1;
    CHECK(!NtConnectPort(&h, &port, 0, 0, 0, 0, 0, 0));
    CHECK(!NtRequestWaitReplyPort(h, bind, reply) && reply[10] == 1);
    return h;
}

static void resolver_ids(void) {
    HANDLE a = resolver_port(), b = resolver_port();
    DWORD msg[99] = {88 | (128 << 16)};
    msg[13] = 9;
    msg[31] = 2;
    CHECK(!NtRequestWaitReplyPort(a, msg, reply) && reply[10] == 3 && reply[13] == 9);
    CHECK(reply[30] == 2 && reply[32] && reply[32] != reply[34]);
    for (int i = 0; i < 5; ++i) msg[26+i] = reply[16+i];
    msg[0] = 356 | (396 << 16);
    msg[15] = 6;
    msg[33] = msg[29];
    CHECK(!NtRequestWaitReplyPort(b, msg, reply) && reply[10] == 4 && reply[14] == 6);
    CHECK(!NtRequestWaitReplyPort(a, msg, reply) && reply[10] == 3);
    CHECK(reply[16] && reply[20] == 2 && reply[22] == 2 && reply[24] != reply[26]);
    msg[31] = 0xffffffff;
    CHECK(!NtRequestWaitReplyPort(a, msg, reply) && reply[10] == 4 && reply[14] == 1783);
    CloseHandle(a);
    CloseHandle(b);
}

void mainCRTStartup(void) {
    dns_query();
    resolver_ids();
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
