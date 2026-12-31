#include "win.h"
#define API __declspec(dllimport)
typedef struct { DWORD type, state, controls, exit, specific, checkpoint, hint, pid, flags; } Status;
API DWORD GetLastError(void);
API HANDLE OpenSCManagerW(WORD*, WORD*, DWORD);
API HANDLE OpenServiceW(HANDLE, WORD*, DWORD);
API BOOL CloseServiceHandle(HANDLE);
API BOOL StartServiceW(HANDLE, DWORD, WORD**);
API BOOL QueryServiceStatusEx(HANDLE, DWORD, BYTE*, DWORD, DWORD*);
API BOOL ControlService(HANDLE, DWORD, Status*);
API HANDLE LoadLibraryW(const WORD*);
API void* LocalAlloc(DWORD, ULONG_PTR);
API void* LocalFree(void*);
API DWORD GetCurrentProcessId(void);
API DWORD GetCurrentThreadId(void);
API BOOL OpenProcessToken(HANDLE, DWORD, HANDLE*);
API BOOL DuplicateTokenEx(HANDLE, DWORD, void*, DWORD, DWORD, HANDLE*);
API BOOL GetTokenInformation(HANDLE, DWORD, void*, DWORD, DWORD*);
API DWORD RpcBindingFromStringBindingW(WORD*, HANDLE*);
API DWORD RpcBindingFree(HANDLE*);
API DWORD RpcEpResolveBinding(HANDLE, void*);

typedef struct { DWORD id[4], version; } Syntax;
static const Syntax interfaces[] = {
    {{0xb25a52bf, 0x4f4ae5dd, 0xa78ca6ae, 0x860e2a27}, 2},
    {{0x8fb74744, 0x4c00b2ff, 0xf99e0dbe, 0x1bfe91a1}, 1},
    {{0x51a227ae, 0x41f2825b, 0xc91aa9b4, 0x18107a55}, 1},
};
static void fail(const char* label, DWORD code) {
    char text[12] = "0x00000000\n";
    for (int i = 9; i >= 2; --i, code >>= 4) text[i] = "0123456789abcdef"[code & 15];
    test_out(label);
    test_fail(text, 1);
}
#define CHECK(x) do { if (!(x)) fail(#x ": ", GetLastError()); } while (0)
static void resolve(DWORD expected) {
    for (unsigned i = 0; i < 3; ++i) {
        static struct {
            DWORD size;
            Syntax iface, transfer;
            void* dispatch;
            DWORD count;
            void *endpoints, *reserved, *interpreter;
            DWORD flags;
        } client = {sizeof(client), {0}, {{0x8a885d04, 0x11c91ceb, 0x0008e89f, 0x6048102b}, 2}};
        client.iface = interfaces[i];
        HANDLE binding;
        CHECK(!RpcBindingFromStringBindingW(L"ncalrpc:", &binding));
        DWORD result = RpcEpResolveBinding(binding, &client);
        if (result != expected) fail("RpcEpResolveBinding: ", result);
        CHECK(!RpcBindingFree(&binding));
    }
}
static void wait_state(HANDLE service, DWORD state) {
    Status status;
    DWORD needed;
    for (int i = 0; i < 500; ++i) {
        CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&status, sizeof(status), &needed));
        if (status.state == state && status.type == 0x20 && !!status.pid == (state == 4)) return;
        if (status.state == 1) fail("stopped: ", status.exit);
        Sleep(10);
    }
    fail("unexpected state: ", status.state);
}

// Offline, in-process LSA package caller. Never use the public SSPI exports:
// on this image they forward to SSPICLI and would test the package catalog.
typedef ULONG_PTR U;
typedef struct { WORD bytes, max; const WORD* text; } Unicode;
typedef struct { DWORD version, state, setup; void* sid; Unicode domain, dns; DWORD guid[4]; } Params;
typedef struct { DWORD pid, tid, attrs, count; void* oid; } Call;
typedef struct { U luid; DWORD pid, tid; BYTE tcb, imp, restricted, flags; DWORD level; HANDLE token; } Client;
typedef struct { DWORD len, type; BYTE* ptr; } Buffer;
typedef struct { DWORD version, count; Buffer* buffers; } Desc;
static HANDLE caller;
static void* allocate(U size) { return LocalAlloc(0x40, size); }
static void release(void* p) { LocalFree(p); }
static BYTE call_info(Call* call) {
    static DWORD count;
    *call = (Call){GetCurrentProcessId(), GetCurrentThreadId(), 0x10 /* SECPKG_CALL_IN_PROC */, ++count, 0};
    return 1;
}
static DWORD client_info(Client* client) {
    U stats[7];
    DWORD size;
    CHECK(GetTokenInformation(caller, 10, stats, sizeof(stats), &size));
    test_zero(client, sizeof(*client));
    client->pid = GetCurrentProcessId();
    client->tid = GetCurrentThreadId();
    client->luid = stats[1];
    client->level = stats[3] >> 32;
    client->token = caller;
    return 0;
}
#define SUCCESS(expr) do { DWORD result = (expr); if (result) fail(#expr ": ", result); } while (0)
static void client_hello(void) {
    HANDLE module = LoadLibraryW(L"schannel.dll");
    CHECK(module);
    DWORD (*start)(DWORD, DWORD*, void***, DWORD*) = GetProcAddress(module, "SpLsaModeInitialize");
    CHECK(start);
    DWORD count, version;
    void** table;
    SUCCESS(start(0x10000, &version, &table, &count));
    CHECK(version == 0x40000 && count == 2 && table);
    HANDLE primary;
    CHECK(OpenProcessToken(GetCurrentProcess(), 10, &primary));
    CHECK(DuplicateTokenEx(primary, 0, 0, 2, 2, &caller));
    CloseHandle(primary);
    static void* callbacks[96] = {[5] = allocate, [6] = release, [16] = client_info, [24] = call_info};
    static Params params = {1, 0x18, 0, 0, {10, 12, L"NTEMU"}, {0, 2, L""}, {0}};
    // Win11 26100, SECPKG_INTERFACE_VERSION_4, two 43-slot tables.
    for (DWORD i = 0; i < count; ++i) {
        DWORD (*init)(U, Params*, void**) = table[43 * i + 8];
        CHECK(init && init == table[8]);
        SUCCESS(init(i + 1, &params, callbacks));
    }
    DWORD (*acquire)(void*, DWORD, void*, void*, void*, void*, U*, U*) = table[12];
    DWORD (*begin)(U, U, Unicode*, DWORD, DWORD, Desc*, U*, Desc*, DWORD*, U*, BYTE*, Buffer*) = table[18];
    DWORD (*drop)(U) = table[14], (*destroy)(U) = table[20];
    U cred = 0, expiry = 0, ctx = 0;
    SUCCESS(acquire(0, 2, 0, 0, 0, 0, &cred, &expiry));
    static BYTE token[65536];
    Buffer out = {sizeof(token), 2, token}, extra = {0};
    Desc input = {0}, output = {0, 1, &out};
    Unicode target = {18, 20, L"localhost"};
    BYTE mapped = 0;
    DWORD attrs = 0;
    DWORD status = begin(cred, 0, &target, 0x8000, 0, &input, &ctx, &output, &attrs, &expiry, &mapped, &extra);
    if (status != 0x90312) fail("SpInitLsaModeContext: ", status);
    CHECK(out.ptr == token && out.len >= 43 && out.len <= sizeof(token));
    CHECK(token[0] == 22 && token[1] == 3 && token[5] == 1);
    CHECK(5u + (token[3] << 8) + token[4] == out.len);
    CHECK(9u + (token[6] << 16) + (token[7] << 8) + token[8] == out.len);
    CHECK(GetModuleHandleA("ncryptsslp.dll") && !GetModuleHandleA("nttls.dll"));
    SUCCESS(destroy(ctx));
    SUCCESS(drop(cred));
    CloseHandle(caller);
    test_out("Schannel ClientHello ok\n");
}

void mainCRTStartup(void) {
    HANDLE scm = OpenSCManagerW(0, 0, 1);
    CHECK(scm);
    HANDLE service = OpenServiceW(scm, L"KeyIso", 0x34);
    CHECK(service);
    CHECK(StartServiceW(service, 0, 0));
    wait_state(service, 4);
    test_out("KeyIso running\n");
    resolve(0);
    test_out("KeyIso endpoints ok\n");
    HANDLE ncrypt = LoadLibraryW(L"ncrypt.dll");
    CHECK(ncrypt);
    DWORD (*open)(U*, const WORD*, DWORD) = GetProcAddress(ncrypt, "NCryptOpenStorageProvider");
    DWORD (*release_provider)(U) = GetProcAddress(ncrypt, "NCryptFreeObject");
    CHECK(open && release_provider);
    U provider = 0;
    SUCCESS(open(&provider, L"Microsoft Software Key Storage Provider", 0));
    SUCCESS(release_provider(provider));
    test_out("NCrypt storage ok\n");
    client_hello();
    Status status;
    CHECK(ControlService(service, 1, &status));
    wait_state(service, 1);
    resolve(1753);
    CHECK(CloseServiceHandle(service) && CloseServiceHandle(scm));
    test_out("KeyIso stopped\n");
    ExitProcess(0);
}
