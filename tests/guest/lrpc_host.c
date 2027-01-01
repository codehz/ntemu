#include "win.h"
#define CHECK(x) do { if (!(x)) test_fail("lrpc host: " #x "\n", __LINE__); } while (0)
typedef struct { WORD len, cap; WORD* buf; } Unicode;
__declspec(dllimport) DWORD NtRequestWaitReplyPort(HANDLE, void*, void*);
__declspec(dllimport) DWORD NtAlpcConnectPort(HANDLE*, Unicode*, void*, void*, DWORD, void*, void*, void*, void*, void*, void*);
__declspec(dllimport) DWORD GetCurrentProcessId(void);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
typedef struct { DWORD count; HANDLE handles[1]; } Bindings;
__declspec(dllimport) DWORD RpcServerInqBindings(Bindings**);
__declspec(dllimport) DWORD RpcBindingVectorFree(Bindings**);
__declspec(dllimport) DWORD RpcBindingToStringBindingW(HANDLE, WORD**);
__declspec(dllimport) DWORD RpcStringBindingParseW(WORD*, WORD**, WORD**, WORD**, WORD**, WORD**);
__declspec(dllimport) DWORD RpcStringFreeW(WORD**);
__declspec(dllimport) DWORD CoInitializeEx(void*, DWORD);
__declspec(dllimport) void CoUninitialize(void);
__declspec(dllimport) DWORD CreateStreamOnHGlobal(HANDLE, BOOL, void****);
__declspec(dllimport) DWORD CoMarshalInterThreadInterfaceInStream(const DWORD*, void*, void****);
__declspec(dllimport) DWORD CoGetInterfaceAndReleaseStream(void*, const DWORD*, void****);
typedef DWORD (*ConnectEx)(HANDLE*, void*, void*, void*, DWORD, void*, void*, void*, void*, void*, void*);
static WORD path[] = L"\\RPC Control\\ntsvcs";
static Unicode name = {sizeof(path)-2, sizeof(path), path};
static DWORD reply[14336];
static HANDLE connect_port(Unicode* port) {
    HANDLE h;
    DWORD qos[20] = {0, 12, 2, 0}; // SecurityImpersonation
    CHECK(!NtAlpcConnectPort(&h, port, 0, qos, 0x20000, 0, 0, 0, 0, 0, 0));
    return h;
}
static void expect_fault(HANDLE h, void* msg, DWORD error) {
    CHECK(!NtRequestWaitReplyPort(h, msg, reply));
    CHECK((reply[0] >> 16) >= 52 && reply[10] == 2 && reply[12] == error);
}
static HANDLE bind_port(void) {
    DWORD msg[28] = {72 | (112 << 16)};
    msg[10] = 1;
    msg[13] = 0x367abb81;
    msg[14] = 0x35f19844;
    msg[15] = 0xf09832ad;
    msg[16] = 0x03100038;
    msg[17] = 2;
    msg[18] = 1;
    HANDLE h = connect_port(&name);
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
    DWORD bind[28] = {72 | (112 << 16)};
    bind[10] = 1;
    bind[13] = 0xe60c73e6;
    bind[14] = 0x11cf88f9;
    bind[15] = 0x2000f19a;
    bind[16] = 0xf4726eaf;
    bind[17] = 2;
    bind[18] = 1;
    HANDLE h = connect_port(&port);
    CHECK(!NtRequestWaitReplyPort(h, bind, reply) && reply[10] == 1);
    return h;
}

// RpcSs binds back to the exporter before allocating OIDs. Marshal a
// real object so COMBASE registers its callback interfaces and listener.
static void exporter_binding(WORD* endpoint) {
    static const DWORD unknown[] = {0, 0, 0xc0, 0x46000000};
    void ***stream, ***packet, ***object;
    CHECK(!CreateStreamOnHGlobal(0, 1, &stream));
    CHECK(!CoMarshalInterThreadInterfaceInStream(unknown, stream, &packet));
    CHECK(!CoGetInterfaceAndReleaseStream(packet, unknown, &object));
    ((DWORD (*)(void*))(*object)[2])(object);
    ((DWORD (*)(void*))(*stream)[2])(stream);
    Bindings* bindings;
    CHECK(!RpcServerInqBindings(&bindings));
    for (DWORD i = 0; i < bindings->count && !endpoint[0]; ++i) {
        WORD *address, *name;
        CHECK(!RpcBindingToStringBindingW(bindings->handles[i], &address));
        CHECK(!RpcStringBindingParseW(address, 0, 0, 0, &name, 0));
        if (name && name[0] == 'O' && name[1] == 'L' && name[2] == 'E') {
            unsigned j = 0;
            for (; j < 31 && name[j]; ++j) endpoint[j] = name[j];
            CHECK(j == 31 && !name[j]);
            endpoint[j] = ']';
        }
        if (name) CHECK(!RpcStringFreeW(&name));
        CHECK(!RpcStringFreeW(&address));
    }
    CHECK(!RpcBindingVectorFree(&bindings));
    CHECK(endpoint[0]);
}

static void resolver_ids(void) {
    CHECK(!CoInitializeEx(0, 0));
    HANDLE a = resolver_port(), b = resolver_port();
    // Connect takes two NDR32 conformant varying strings before the
    // optional process data, flags, machine type and reserved OID count.
    static struct {
        DWORD header[26];
        DWORD desktop[4];
        WORD desktop_name[16];
        DWORD image[4];
        WORD image_name[14];
        DWORD process_data, flags, machine, reserved;
    } connect = {
        {0, [13] = 9}, {0x20000, 16, 0, 16}, L"WinSta0\\Default",
        {0x20004, 14, 0, 14}, L"lrpc_host.exe", 0, 0, 0x8664, 2
    };
    connect.header[0] = (sizeof(connect) - 40) | (sizeof(connect) << 16);
    CHECK(!NtRequestWaitReplyPort(a, &connect, reply) && reply[10] == 3 && reply[13] == 9);
    // NDR32 DUALSTRINGARRAY: conformant WORD array, then aligned MID,
    // reserved OID count and hyper-aligned OIDs.
    DWORD size = reply[0] >> 16;
    CHECK(size >= 100 && size <= sizeof(reply) && reply[22] && reply[23] <= (size - 100) / 2);
    DWORD count = ((100 + 2 * reply[23] + 7) & ~7u) / 4 + 2;
    CHECK((count + 7) * 4 <= size && reply[count] == 2 && reply[count + 6] == 2);
    CHECK((reply[count + 2] || reply[count + 3]) && (reply[count + 4] || reply[count + 5]));
    CHECK(reply[count + 2] != reply[count + 4] || reply[count + 3] != reply[count + 5]);
    // Win11 COM supplies two conformant DUALSTRINGARRAYs. The first
    // carries an OLE endpoint, the second the local WinNT principal.
    // Security offsets and lengths count WORDs, excluding the header.
    static struct Allocation {
        DWORD msg[70];
        DWORD string_count;
        WORD string_size, security_offset;
        WORD endpoint[45];
        DWORD security_count;
        WORD security_size, principal_offset;
        WORD empty[2], authn, authz;
        WORD principal[21];
    } request = {
        {0}, 45, 45, 43, L"ncalrpc:[",
        25, 25, 2, {0}, 10, 0xffff, L"NTEMU\\Administrator"
    };
    exporter_binding(request.endpoint + 9);
    DWORD* msg = request.msg;
    msg[31] = connect.reserved;
    for (int i = 0; i < 5; ++i) msg[26+i] = reply[16+i];
    // ServerAllocateOXIDAndOIDs: the context is opaque, not a PID.
    DWORD length = __builtin_offsetof(struct Allocation, principal) + sizeof(request.principal);
    msg[0] = (length - 40) | (length << 16);
    msg[13] = 10;
    msg[15] = 6;
    msg[32] = GetCurrentThreadId();
    msg[33] = GetCurrentProcessId();
    msg[34] = 5;
    msg[35] = 0x70005; // COMVERSION 5.7
    msg[36] = 3;
    msg[41] = 0xfc00; // IPID of the local remote-unknown object
    msg[42] = 0xffffffff;
    msg[43] = msg[33];
    msg[44] = msg[32];
    msg[45] = 0x00800000; // STA exporter, identified by the nonzero thread ID
    // NDR user-marshalled HSTRING fields have inline "User" markers
    // and deferred "WdtP" entries even when all three are empty.
    msg[55] = msg[56] = msg[57] = 0x72657355;
    msg[60] = msg[33]; // non-null exporter GUID
    msg[61] = msg[32];
    msg[64] = msg[66] = msg[68] = 0x50746457;
    expect_fault(b, &request, 6);
    CHECK(!NtRequestWaitReplyPort(a, &request, reply) && reply[10] == 3 && reply[13] == 10);
    CHECK((reply[0] >> 16) >= 120 && reply[20] == 2 && reply[22] == 2 && reply[28] == 2 && !reply[29]);
    CHECK((reply[16] || reply[17]) && (reply[24] || reply[25]) && (reply[26] || reply[27]));
    CHECK(reply[24] != reply[26] || reply[25] != reply[27]);
    msg[31] = 0xffffffff;
    expect_fault(a, &request, 1783);
    CloseHandle(a);
    CloseHandle(b);
    CoUninitialize();
}

void mainCRTStartup(void) {
    dns_query();
    resolver_ids();
    HANDLE a = bind_port(), b = bind_port();
    DWORD msg[31] = {72 | (112 << 16)};
    msg[13] = 42;
    msg[15] = 64;
    msg[27] = 1;
    CHECK(!NtRequestWaitReplyPort(a, msg, reply));
    CHECK((reply[0] >> 16) >= 88 && reply[10] == 3 && reply[13] == 42 && reply[17] && !reply[21]);
    msg[0] = 84 | (124 << 16);
    msg[15] = 0;
    for (int i = 0; i < 5; ++i) msg[26+i] = reply[16+i];
    expect_fault(b, msg, 6);
    CHECK(!NtRequestWaitReplyPort(a, msg, reply) && (reply[0] >> 16) >= 88 && reply[10] == 3 && !reply[21]);
    expect_fault(a, msg, 6);
    CloseHandle(a);
    CloseHandle(b);
    test_out("lrpc host ok\n");
    ExitProcess(0);
}
