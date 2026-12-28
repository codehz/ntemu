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
    // Demand the System listener before querying its live registration.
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
    CHECK(m.length == 24 && ((DWORD*)m.buffer)[1] && !((DWORD*)m.buffer)[5]);
    I_RpcFreeBuffer(&m);
    // EPM and DNS share a host. Resolve DNS without first opening it by name.
    CHECK(!RpcBindingFromStringBindingW(input, &binding));
    CHECK(!RpcEpResolveBinding(binding, &dns_client));
    test_zero(&m, sizeof(m));
    m.binding = binding;
    m.interface = &dns_client;
    m.representation = 0x10;
    m.method = 1;
    m.length = 4;
    CHECK(!I_RpcGetBuffer(&m));
    *(DWORD*)m.buffer = 0;
    CHECK(!I_RpcSendReceive(&m));
    DWORD* network = m.buffer;
    CHECK(m.length >= 92 && network[0] && network[1] == network[14] && !network[m.length / 4 - 1]);
    I_RpcFreeBuffer(&m);
    test_out(" scm ok\n");
    ExitProcess(0);
}
