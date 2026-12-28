#include "win.h"
#define CHECK(x) do { if (!(x)) test_fail("lsa: " #x "\n", __LINE__); } while (0)
#define API __declspec(dllimport) DWORD __stdcall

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
static Client client = {
    sizeof(Client),
    {0x4f32adc8, 0x6052, 0x4a04, {0x87,1,0x29,0x3c,0xcf,0x20,0x96,0xf0}, 1, 0},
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
typedef struct {
    void *base, *allocation;
    DWORD allocation_protect, padding;
    ULONG_PTR size;
    DWORD state, protect, type;
} MemoryInfo;
API RpcBindingFromStringBindingW(WORD*, HANDLE*);
API RpcBindingFree(HANDLE*);
API I_RpcGetBuffer(Message*);
API I_RpcSendReceive(Message*);
API I_RpcFreeBuffer(Message*);
API LsaFreeReturnBuffer(void*);
API GetLastError(void);
__declspec(dllimport) BYTE __stdcall GetUserNameExW(DWORD, WORD*, DWORD*);
__declspec(dllimport) ULONG_PTR __stdcall VirtualQuery(void*, MemoryInfo*, ULONG_PTR);

static DWORD* request(Message* m, HANDLE binding, DWORD method, DWORD length) {
    test_zero(m, sizeof(*m));
    m->binding = binding;
    m->interface = &client;
    m->representation = 0x10;
    m->method = method;
    m->length = length;
    CHECK(!I_RpcGetBuffer(m));
    test_zero(m->buffer, length);
    return m->buffer;
}

static void check_text(const WORD* text, const WORD* expected) {
    do { CHECK(*text++ == *expected); } while (*expected++);
}

// The two embedded x64 UNICODE_STRING pointers are only DWORD-aligned on the wire.
static WORD* string_data(const DWORD* wire, DWORD capacity) {
    CHECK(wire[0] == ((capacity << 16) | (capacity - 2)));
    return (WORD*)((ULONG_PTR)wire[2] | ((ULONG_PTR)wire[3] << 32));
}

static void catalog(HANDLE binding) {
    Message m;
    request(&m, binding, 0, 8);
    CHECK(!I_RpcSendReceive(&m));
    DWORD* reply = m.buffer;
    CHECK(m.length == 32 && reply[1] == 1 && !reply[7]);
    DWORD context[5];
    for (DWORD i = 0; i < 5; ++i) context[i] = reply[2 + i];
    CHECK(!I_RpcFreeBuffer(&m));

    for (DWORD call = 0; call < 3; ++call) {
        DWORD* input = request(&m, binding, 3, 244);
        for (DWORD i = 0; i < 5; ++i) input[i] = context[i];
        input[5] = input[6] = 0xd8;
        input[7] = 0xd800b0;
        input[7 + 10] = 4; // GetBinding, index zero
        CHECK(!I_RpcSendReceive(&m));
        reply = m.buffer;
        CHECK(m.length == 264 && !reply[65]);
        CHECK(reply[0] == 0xd8 && reply[1] && reply[2] == 0xd8);
        DWORD* packet = reply + 3;
        CHECK(packet[10] == 4 && !packet[11]);
        WORD* name = string_data(packet + 18, sizeof(L"ntemu"));
        WORD* comment = string_data(packet + 22, sizeof(L"Local SSPI catalog"));
        CHECK(!I_RpcFreeBuffer(&m));

        // Both strings must outlive the RPC reply, with one caller-owned allocation.
        MemoryInfo info;
        CHECK(VirtualQuery(name, &info, sizeof(info)) == sizeof(info));
        CHECK(info.allocation == name && info.state == 0x1000 && info.type == 0x20000); // MEM_COMMIT, MEM_PRIVATE
        CHECK(comment == name + 6 && info.size >= sizeof(L"ntemu\0Local SSPI catalog"));
        check_text(name, L"ntemu");
        check_text(comment, L"Local SSPI catalog");
        CHECK(!LsaFreeReturnBuffer(name));
        CHECK(VirtualQuery(name, &info, sizeof(info)) == sizeof(info));
        CHECK(info.state == 0x10000); // MEM_FREE
    }
}

void mainCRTStartup(void) {
    HANDLE binding;
    CHECK(!RpcBindingFromStringBindingW(L"ncalrpc:[lsasspirpc]", &binding));
    catalog(binding);
    CHECK(!RpcBindingFree(&binding));

    WORD name[32];
    DWORD count = 2;
    CHECK(!GetUserNameExW(2, name, &count)); // NameSamCompatible
    CHECK(GetLastError() == 234 && count == 11); // ERROR_MORE_DATA, including NUL
    name[10] = 0xffff;
    CHECK(GetUserNameExW(2, name, &count) && count == 10);
    check_text(name, L"NTEMU\\user");
    count = sizeof(name) / sizeof(*name);
    CHECK(GetUserNameExW(3, name, &count) && count == 4); // NameDisplay
    check_text(name, L"user");
    test_out("lsa catalog and username ok\n");
    ExitProcess(0);
}
