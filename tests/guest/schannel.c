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
API HANDLE OpenProcess(DWORD, BOOL, DWORD);
API BOOL QueryFullProcessImageNameW(HANDLE, DWORD, WORD*, DWORD*);
API BOOL ProcessIdToSessionId(DWORD, DWORD*);
API HANDLE LoadLibraryW(const WORD*);
typedef struct { ULONG_PTR lower, upper; } SecHandle;
typedef struct { DWORD len, type; BYTE* ptr; } Buffer;
typedef struct { DWORD version, count; Buffer* buffers; } Desc;
API DWORD AcquireCredentialsHandleW(void*, const WORD*, DWORD, void*, void*, void*, void*, SecHandle*, ULONG_PTR*);
API DWORD InitializeSecurityContextW(SecHandle*, SecHandle*, const WORD*, DWORD, DWORD, DWORD,
                                     Desc*, DWORD, SecHandle*, Desc*, DWORD*, ULONG_PTR*);
API DWORD FreeCredentialsHandle(SecHandle*);
API DWORD DeleteSecurityContext(SecHandle*);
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
static void resolve(unsigned i, DWORD expected) {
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
static DWORD wait_state(HANDLE service, DWORD state) {
    Status status;
    DWORD needed;
    for (int i = 0; i < 500; ++i) {
        CHECK(QueryServiceStatusEx(service, 0, (BYTE*)&status, sizeof(status), &needed));
        if (status.state == state && status.type == 0x20 && !!status.pid == (state == 4)) return status.pid;
        if (status.state == 1) fail("stopped: ", status.exit);
        Sleep(10);
    }
    fail("unexpected state: ", status.state);
    return 0;
}

// Use the actual LSA package boundary, with no private package callback table.
typedef ULONG_PTR U;
#define SUCCESS(expr) do { DWORD result = (expr); if (result) fail(#expr ": ", result); } while (0)
static void client_hello(void) {
    SecHandle cred, ctx;
    U expiry;
    SUCCESS(AcquireCredentialsHandleW(0, L"Schannel", 2, 0, 0, 0, 0, &cred, &expiry));
    static BYTE token[65536];
    Buffer out = {sizeof(token), 2, token};
    Desc output = {0, 1, &out};
    DWORD attrs = 0;
    DWORD status = InitializeSecurityContextW(&cred, 0, L"localhost", 0x8000, 0, 0, 0, 0,
                                              &ctx, &output, &attrs, &expiry);
    if (status != 0x90312) fail("InitializeSecurityContextW: ", status);
    CHECK(out.ptr == token && out.len >= 43 && out.len <= sizeof(token));
    CHECK(token[0] == 22 && token[1] == 3 && token[5] == 1);
    CHECK(5u + (token[3] << 8) + token[4] == out.len);
    CHECK(9u + (token[6] << 16) + (token[7] << 8) + token[8] == out.len);
    CHECK(GetModuleHandleA("schannel.dll") && !GetModuleHandleA("nttls.dll"));
    CHECK(!GetModuleHandleA("lsasrv.dll") && !GetModuleHandleA("sspisrv.dll"));
    SUCCESS(DeleteSecurityContext(&ctx));
    SUCCESS(FreeCredentialsHandle(&cred));
    test_out("Schannel ClientHello ok\n");
}

void mainCRTStartup(void) {
    HANDLE scm = OpenSCManagerW(0, 0, 1);
    CHECK(scm);
    HANDLE service = OpenServiceW(scm, L"KeyIso", 0x34);
    CHECK(service);
    wait_state(service, 1);
    resolve(2, 1753); // Registered by KeyIso, but not a start trigger.
    wait_state(service, 1);
    resolve(0, 0);
    DWORD pid = wait_state(service, 4), session;
    CHECK(ProcessIdToSessionId(pid, &session) && session == 0);
    HANDLE authority = OpenProcess(0x101000, 0, pid);
    WORD image[512], suffix[] = L"\\lsass.exe";
    DWORD length = 512, count = sizeof(suffix) / sizeof(WORD) - 1;
    CHECK(authority && QueryFullProcessImageNameW(authority, 0, image, &length) && length >= count);
    for (DWORD i = 0; i < count; ++i) CHECK(image[length - count + i] == suffix[i]);
    test_out("KeyIso running\n");
    resolve(1, 0);
    resolve(2, 0);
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
    CHECK(WaitForSingleObject(authority, 0) == WAIT_TIMEOUT);
    resolve(2, 1753);
    resolve(1, 0); // Second TriggerInfo entry must start a fresh generation.
    CHECK(wait_state(service, 4) == pid);
    resolve(0, 0);
    CHECK(ControlService(service, 1, &status));
    wait_state(service, 1);
    resolve(2, 1753);
    CHECK(WaitForSingleObject(authority, 0) == WAIT_TIMEOUT && CloseHandle(authority));
    CHECK(CloseServiceHandle(service) && CloseServiceHandle(scm));
    test_out("KeyIso stopped\n");
    ExitProcess(0);
}
