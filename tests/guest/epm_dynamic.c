// A bare RPCRT4 dispatch table is enough to exercise transport and EPM
// independently of MIDL code generation or an application protocol.
#include "win.h"
#define API __declspec(dllimport) DWORD
#define RPC(call) do { DWORD s = (call); if (s) test_fail(#call " failed\n", s); } while (0)
#define CHECK(x) do { if (!(x)) test_fail(#x " failed\n", __LINE__); } while (0)

typedef struct {
    HANDLE binding;
    DWORD representation;
    void* buffer;
    DWORD length, method;
    void *syntax, *interface, *reserved, *manager, *import;
    DWORD flags;
} Message;
typedef struct { DWORD id[4], version; } Syntax;
typedef struct {
    DWORD size;
    Syntax interface, transfer;
    void* dispatch;
    DWORD count;
    void *endpoints, *reserved, *interpreter;
    DWORD flags;
} Interface;
API RpcBindingFromStringBindingW(WORD*, HANDLE*);
API RpcEpResolveBinding(HANDLE, Interface*);
API RpcBindingFree(HANDLE*);
API I_RpcGetBuffer(Message*);
API I_RpcSendReceive(Message*);
API I_RpcFreeBuffer(Message*);
API RpcServerUseProtseqW(WORD*, DWORD, void*);
API RpcServerRegisterIf(Interface*, void*, void*);
API RpcServerInqBindings(void**);
API RpcBindingVectorFree(void**);
API RpcServerListen(DWORD, DWORD, DWORD);
API RpcEpRegisterW(Interface*, void*, void*, WORD*);
API RpcEpUnregister(Interface*, void*, void*);
__declspec(dllimport) char* GetCommandLineA(void);

static void dispatch(Message* msg) {
    CHECK(!msg->method && msg->length == 4);
    DWORD value = *(DWORD*)msg->buffer;
    RPC(I_RpcGetBuffer(msg));
    *(DWORD*)msg->buffer = value * 3 + 7;
}
static void (*methods[])(Message*) = {dispatch};
static struct { DWORD count; void (**table)(Message*); ULONG_PTR reserved; } table = {1, methods, 0};
static Interface iface = {
    sizeof(Interface), {{0x9e6f1a44, 0x4d5e2c81, 0x7742119a, 0x67452301}, 1},
    {{0x8a885d04, 0x11c91ceb, 0x0008e89f, 0x6048102b}, 2}
};
static void resolve(WORD* address, DWORD expected, BOOL call) {
    HANDLE binding;
    RPC(RpcBindingFromStringBindingW(address, &binding));
    Interface client = iface;
    client.dispatch = 0;
    CHECK(RpcEpResolveBinding(binding, &client) == expected);
    if (call) {
        Message msg;
        test_zero(&msg, sizeof(msg));
        msg.binding = binding;
        msg.interface = &client;
        msg.representation = 0x10;
        msg.length = 4;
        RPC(I_RpcGetBuffer(&msg));
        *(DWORD*)msg.buffer = 42;
        RPC(I_RpcSendReceive(&msg));
        CHECK(msg.length == 4 && *(DWORD*)msg.buffer == 133);
        RPC(I_RpcFreeBuffer(&msg));
    }
    RPC(RpcBindingFree(&binding));
}
static void child(char mode) {
    char path[600], cmd[] = "epm_dynamic.exe C";
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    CHECK(GetModuleFileNameA(0, path, sizeof(path)) < sizeof(path));
    cmd[sizeof(cmd) - 2] = mode;
    CHECK(CreateProcessA(path, cmd, 0, 0, 1, 0, 0, 0, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && !code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
void mainCRTStartup(void) {
    char* cmd = GetCommandLineA();
    char mode = cmd[test_strlen(cmd) - 1];
    if (mode == 'C' || mode == 'M') {
        resolve(L"ncalrpc:", mode == 'C' ? 0 : 1753, mode == 'C');
        ExitProcess(0);
    }
    void* bindings = 0;
    iface.dispatch = &table;
    RPC(RpcServerUseProtseqW(L"ncalrpc", 10, 0));
    RPC(RpcServerRegisterIf(&iface, 0, 0));
    RPC(RpcServerInqBindings(&bindings));
    RPC(RpcServerListen(1, 10, 1));
    // A named registration must not satisfy nil-object or other-object lookups.
    DWORD uuid[4] = {0x7ab13456, 0x4a821234, 0x33221180, 0x77665544};
    struct { DWORD count; DWORD* object; } objects = {1, uuid};
    WORD* named = L"7ab13456-1234-4a82-8011-223344556677@ncalrpc:";
    RPC(RpcEpRegisterW(&iface, bindings, &objects, L"object"));
    resolve(named, 0, 0);
    resolve(L"7ab13457-1234-4a82-8011-223344556677@ncalrpc:", 1753, 0);
    resolve(L"ncalrpc:", 1753, 0);
    RPC(RpcEpRegisterW(&iface, bindings, 0, L"ntemu test"));
    RPC(RpcEpUnregister(&iface, bindings, &objects));
    // Native EPM falls back to a nil registration when the named one is gone.
    resolve(named, 0, 0);
    child('C');
    if (mode == 'A') TerminateProcess(GetCurrentProcess(), 0); // no rundown
    RPC(RpcEpUnregister(&iface, bindings, 0));
    resolve(named, 1753, 0);
    RPC(RpcBindingVectorFree(&bindings));
    child('M');
    child('A');
    child('M');
    test_out("epm_dynamic ok\n");
    ExitProcess(0);
}
