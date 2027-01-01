#include "current_sid.h"

#define CHECK(x) do { if (!(x)) test_fail("alpc: " #x "\n", __LINE__); } while (0)
#define VIEW_ATTR 0x40000000u
#define HANDLE_ATTR 0x10000000u
#define SYNC_REQUEST 0x20000u
#define REPLY 1u
#define PORT_DISCONNECTED 0xc0000037u

typedef struct { WORD length, maximum; WORD* text; } String;
typedef struct { DWORD length; HANDLE root; String* name; DWORD flags; void* sd; void* qos; } Object;
typedef struct {
    DWORD flags, qos_length, impersonation, tracking;
    ULONG_PTR max_message, bandwidth, pool, section, view, total;
    DWORD types, reserved;
} PortAttrs;
typedef struct {
    WORD data, total, type, offset;
    ULONG_PTR pid, tid;
    DWORD id;
    ULONG_PTR callback;
} Header;
typedef struct { Header header; ULONG_PTR value; } Message;
typedef struct { DWORD allocated, valid; ULONG_PTR storage[16]; } Attrs;
typedef struct { DWORD flags; HANDLE section; volatile DWORD* base; ULONG_PTR size; } View;
typedef struct { DWORD flags; HANDLE handle; DWORD type, access; } HandleAttr;
_Static_assert(sizeof(Header) == 40 && sizeof(PortAttrs) == 72, "ALPC x64 ABI");

#define API(name, ...) static DWORD (__stdcall *name)(__VA_ARGS__)
API(NtAlpcCreatePort, HANDLE*, Object*, PortAttrs*);
API(NtTraceControl, DWORD, void*, DWORD, void*, DWORD, DWORD*);
API(NtAlpcConnectPort, HANDLE*, String*, Object*, PortAttrs*, DWORD, void*, Message*, DWORD*, Attrs*, Attrs*, long long*);
API(NtAlpcAcceptConnectPort, HANDLE*, HANDLE, DWORD, Object*, PortAttrs*, void*, Message*, Attrs*, BYTE);
API(NtAlpcSendWaitReceivePort, HANDLE, DWORD, Message*, Attrs*, Message*, ULONG_PTR*, Attrs*, long long*);
static WORD path[] = L"\\RPC Control\\ntemu-alpc-sid";
static String name = {sizeof(path) - 2, sizeof(path), path};
static PortAttrs limits = {.flags = 0x20000, .qos_length = 12, .impersonation = 2,
                           .max_message = 512, .section = 65536, .view = 65536, .total = 65536, .types = ~0u};
static long long timeout = -50000000;

static BYTE system_sid[] = {1,1,0,0,0,0,0,5,18,0,0,0};
static void child(void) {
    HANDLE port;
    CurrentUser user;
    current_user(&user);
    CHECK(NtAlpcConnectPort(&port, &name, 0, &limits, 0, system_sid, 0, 0, 0, 0, &timeout) == 0xc0000022);
    CHECK(!NtAlpcConnectPort(&port, &name, 0, &limits, 0, user.sid, 0, 0, 0, 0, &timeout));
    CloseHandle(port);
    ExitProcess(0);
}

void mainCRTStartup(void) {
    void* dll = GetModuleHandleA("ntdll.dll");
#define LOAD(fn) CHECK((fn = GetProcAddress(dll, #fn)) != 0)
    LOAD(NtAlpcCreatePort);
    LOAD(NtTraceControl);
    LOAD(NtAlpcConnectPort);
    LOAD(NtAlpcAcceptConnectPort);
    LOAD(NtAlpcSendWaitReceivePort);
    WORD flag[2];
    if (GetEnvironmentVariableW(L"NTEMU_ALPC_SID_CHILD", flag, 2)) child();
    Object object = {sizeof(Object), 0, &name, 0x40, 0, 0};
    HANDLE listener, port;
    // Only the managed authority may publish the reverse channel or
    // connect to the kernel security reference monitor.
    WORD rm[] = L"\\SeRmCommandPort", lsa[] = L"\\SeLsaCommandPort";
    String monitor = {sizeof(rm) - 2, sizeof(rm), rm};
    String commands = {sizeof(lsa) - 2, sizeof(lsa), lsa};
    Object reserved = {sizeof(Object), 0, &commands, 0x40, 0, 0};
    CHECK(NtAlpcCreatePort(&listener, &reserved, &limits) == 0xc0000022);
    CHECK(NtAlpcConnectPort(&port, &monitor, 0, &limits, SYNC_REQUEST, 0, 0, 0, 0, 0, &timeout) == 0xc0000022);
    // An ordinary process cannot squat on a fixed service listener.
    WORD dns[] = L"\\RPC Control\\DNSResolver";
    String resolver = {sizeof(dns) - 2, sizeof(dns), dns};
    Object fixed = {sizeof(Object), 0, &resolver, 0x40, 0, 0};
    CHECK(NtAlpcCreatePort(&listener, &fixed, &limits) == 0xc0000022);
    WORD log[] = L"\\RPC Control\\eventlog";
    String log_name = {sizeof(log) - 2, sizeof(log), log};
    Object eventlog = {sizeof(Object), 0, &log_name, 0x40, 0, 0};
    DWORD log_status = NtAlpcCreatePort(&listener, &eventlog, &limits);
    CHECK(log_status == 0xc0000022 || log_status == 0xc0000035);
    WORD cache[] = L"\\BaseNamedObjects\\FontCachePort";
    String cache_name = {sizeof(cache) - 2, sizeof(cache), cache};
    Object font = {sizeof(Object), 0, &cache_name, 0x40, 0, 0};
    DWORD status = NtAlpcCreatePort(&listener, &font, &limits);
    CHECK(status == 0xc0000022 || status == 0xc0000035); // service may already be listening
    WORD policy[] = L"\\RPC Control\\LSARPC_ENDPOINT";
    String policy_name = {sizeof(policy) - 2, sizeof(policy), policy};
    Object policy_object = {sizeof(Object), 0, &policy_name, 0x40, 0, 0};
    CHECK(NtAlpcCreatePort(&listener, &policy_object, &limits) == 0xc0000022);
    WORD sam[] = L"\\RPC Control\\SamSs LPC";
    String endpoint = {sizeof(sam) - 2, sizeof(sam), sam};
    Object account = {sizeof(Object), 0, &endpoint, 0x40, 0, 0};
    CHECK(NtAlpcCreatePort(&listener, &account, &limits) == 0xc0000022);
    DWORD returned = 0;
    CHECK(NtTraceControl(0x18, 0, 0, 0, 0, &returned) == 0xc0000022);
    // A protected empty DACL denies even the creator PORT_CONNECT.
    DWORD deny[] = {0x90040001, 0, 0, 0, 20, 0x80002, 0};
    object.sd = deny;
    CHECK(!NtAlpcCreatePort(&listener, &object, &limits));
    CHECK(NtAlpcConnectPort(&port, &name, 0, &limits, 0, 0, 0, 0, 0, 0, &timeout) == 0xc0000022);
    CloseHandle(listener);
    object.sd = 0;
    CHECK(!NtAlpcCreatePort(&listener, &object, &limits));
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    char app[600], cmd[600];
    test_sibling(app, sizeof(app), "alpc_sid.exe");
    test_copy(cmd, app);
    CHECK(SetEnvironmentVariableW(L"NTEMU_ALPC_SID_CHILD", L"1"));
    CHECK(CreateProcessA(app, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    Message msg;
    ULONG_PTR size = sizeof(msg);
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &msg, &size, 0, &timeout));
    CHECK(msg.header.pid == pi.dwProcessId);
    CHECK(!NtAlpcAcceptConnectPort(&port, listener, 0, 0, &limits, 0, &msg, 0, 1));
    DWORD code;
    CHECK(!WaitForSingleObject(pi.hProcess, 5000) && GetExitCodeProcess(pi.hProcess, &code) && !code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(port);
    CloseHandle(listener);
    test_out("alpc sid ok\n");
    ExitProcess(0);
}
