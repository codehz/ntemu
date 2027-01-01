#include "win.h"
#define CHECK(x) do { if (!(x)) test_fail("epm: " #x "\n", __LINE__); } while (0)
#define API __declspec(dllimport) DWORD __stdcall
// RpcEpResolveBinding expects RPC_CLIENT_INTERFACE, not a bare UUID.
typedef struct {
    DWORD id;
    WORD b, c;
    BYTE tail[8];
    WORD major, minor;
} Syntax;
typedef struct {
    DWORD size;
    Syntax interface, transfer;
    void* dispatch;
    DWORD count;
    void *endpoints, *reserved, *interpreter;
    DWORD flags;
} Client;
// Fixed Windows interfaces ship protocol endpoint metadata in the client
// stub. Only the built-in SCM additionally inserts both towers into EPM.
typedef struct { char *protocol, *endpoint; } Endpoint;
#ifndef BUILTIN_EPM
static Endpoint scm_port = {"ncalrpc", "NTSVCS"};
static Endpoint dns_port = {"ncalrpc", "DNSRESOLVER"};
#endif
static Client scm_client = {
    sizeof(Client),
    {0x367abb81, 0x9844, 0x35f1, {0xad,0x32,0x98,0xf0,0x38,0,0x10,3}, 2, 0},
    {0x8a885d04, 0x1ceb, 0x11c9, {0x9f,0xe8,8,0,0x2b,0x10,0x48,0x60}, 2, 0}
};
static Client dns_client = {
    sizeof(Client),
    {0x45776b01, 0x5956, 0x4485, {0x9f,0x80,0xf4,0x28,0xf7,0xd6,1,0x29}, 2, 0},
    {0x8a885d04, 0x1ceb, 0x11c9, {0x9f,0xe8,8,0,0x2b,0x10,0x48,0x60}, 2, 0}
};

typedef struct {
    HANDLE binding;
    DWORD representation;
    void* buffer;
    DWORD length, method;
    void *syntax, *interface, *reserved, *manager, *import;
    DWORD flags;
} Message;
API RpcStringBindingComposeW(WORD*, WORD*, WORD*, WORD*, WORD*, WORD**);
API RpcBindingFromStringBindingW(WORD*, HANDLE*);
API RpcBindingToStringBindingW(HANDLE, WORD**);
API RpcEpResolveBinding(HANDLE, Client*);
API I_RpcGetBuffer(Message*);
API I_RpcSendReceive(Message*);
API I_RpcFreeBuffer(Message*);
__declspec(dllimport) HANDLE __stdcall OpenSCManagerW(WORD*, WORD*, DWORD);
void mainCRTStartup(void) {
#ifndef BUILTIN_EPM
    scm_client.count = dns_client.count = 1;
    scm_client.endpoints = &scm_port;
    dns_client.endpoints = &dns_port;
#endif
    CHECK(OpenSCManagerW(0, 0, 1));
    HANDLE binding;
    WORD *input, *output;
    CHECK(!RpcStringBindingComposeW(0, L"ncalrpc", 0, 0, 0, &input));
    CHECK(!RpcBindingFromStringBindingW(input, &binding));
    CHECK(!RpcEpResolveBinding(binding, &scm_client));
    CHECK(!RpcBindingToStringBindingW(binding, &output));
    char text[64];
    DWORD i = 0;
    while (i < 63 && output[i]) { text[i] = output[i]; ++i; }
    text[i] = 0;
    test_out(text);
    CHECK(!RpcBindingFromStringBindingW(output, &binding));
    Message m;
    test_zero(&m, sizeof(m));
    m.binding = binding;
    m.interface = &scm_client;
    m.representation = 0x10;
    m.method = 64;
    m.length = 8;
    CHECK(!I_RpcGetBuffer(&m));
    ((DWORD*)m.buffer)[0] = 0;
    ((DWORD*)m.buffer)[1] = 1;
    CHECK(!I_RpcSendReceive(&m));
    // Win11's extended OpenSCManager reply includes additional output
    // fields after the context. The hand-written stub returns only status.
    CHECK((m.length == 24 || m.length == 64) && ((DWORD*)m.buffer)[1] &&
          !((DWORD*)m.buffer)[m.length / 4 - 1]);
    I_RpcFreeBuffer(&m);
    // Resolve the DNS interface before any direct connection.
    CHECK(!RpcBindingFromStringBindingW(input, &binding));
    CHECK(!RpcEpResolveBinding(binding, &dns_client));
    CHECK(!RpcBindingToStringBindingW(binding, &output));
    static const WORD expected[] = L"ncalrpc:[DNSRESOLVER]";
    for (i = 0; i < sizeof(expected) / sizeof(*expected); ++i) CHECK(output[i] == expected[i]);
    test_out(" scm ok\n");
    ExitProcess(0);
}
