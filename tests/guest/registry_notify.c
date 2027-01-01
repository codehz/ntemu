#include "win.h"

typedef unsigned short WCHAR;
typedef struct { WORD Length, MaximumLength; DWORD pad; WCHAR* Buffer; } USTR;
typedef struct { DWORD Length, pad; HANDLE Root; USTR* Name; DWORD Attributes, pad1; void* sd; void* qos; } OA;
typedef struct { unsigned long long Status, Information; } IOSB;
typedef DWORD (__stdcall *CreateKey)(HANDLE*, DWORD, OA*, DWORD, USTR*, DWORD, DWORD*);
typedef DWORD (__stdcall *SetValue)(HANDLE, USTR*, DWORD, DWORD, void*, DWORD);
typedef DWORD (__stdcall *Notify)(HANDLE, HANDLE, void*, void*, IOSB*, DWORD, BOOL, void*, DWORD, BOOL);
#define STR(s) {sizeof(s)-2,sizeof(s),0,s}

void mainCRTStartup(void) {
    HANDLE lib = GetModuleHandleA("ntdll.dll");
    CreateKey create = (CreateKey)GetProcAddress(lib, "NtCreateKey");
    SetValue set = (SetValue)GetProcAddress(lib, "NtSetValueKey");
    Notify notify = (Notify)GetProcAddress(lib, "NtNotifyChangeKey");
    if (!create || !set || !notify) test_fail("registry_notify: exports missing\n", 1);
    USTR path = STR(L"\\Registry\\Machine\\Software\\NtEmuNotifyTest");
    USTR value = STR(L"Changed");
    OA oa = {sizeof(OA), 0, 0, &path, 0x40, 0, 0, 0};
    HANDLE key, event = CreateEventA(0, 1, 0, 0);
    DWORD disposition;
    IOSB io;
    if (!event || create(&key, 0xf003f, &oa, 0, 0, 1, &disposition)) test_fail("registry_notify: setup failed\n", 2);
    WCHAR child[2];
    if (GetEnvironmentVariableW(L"NTEMU_NOTIFY_CHILD", child, 2)) {
        DWORD data = 0x12345678;
        ExitProcess(set(key, &value, 0, 4, &data, sizeof(data)) != 0);
    }
    if (notify(key, event, 0, 0, &io, 0x10000000, 0, 0, 0, 1) != 0xc000000d)
        test_fail("registry_notify: missing filter accepted\n", 7);
    DWORD status = notify(key, event, 0, 0, &io, 0x10000004, 0, 0, 0, 1);
    if (status != 0x103 || io.Status != 0x103) test_fail("registry_notify: pending failed\n", 3);
    char app[600], cmd[600];
    test_sibling(app, sizeof(app), "registry_notify.exe");
    test_copy(cmd, app);
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!SetEnvironmentVariableW(L"NTEMU_NOTIFY_CHILD", L"1") ||
        !CreateProcessA(app, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) test_fail("registry_notify: spawn failed\n", 4);
    DWORD code;
    if (WaitForSingleObject(pi.hProcess, 5000) || !GetExitCodeProcess(pi.hProcess, &code) || code)
        test_fail("registry_notify: child failed\n", 6);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (WaitForSingleObject(event, 3000) != WAIT_OBJECT_0 || io.Status) test_fail("registry_notify: completion failed\n", 5);
    if (notify(key, event, 0, 0, &io, 4, 0, 0, 0, 1) != 0x103 || !CloseHandle(key) ||
        WaitForSingleObject(event, 3000) || io.Status != 0x10b) test_fail("registry_notify: cleanup failed\n", 7);
    CloseHandle(event);
    test_out("registry_notify ok\n");
    ExitProcess(0);
}
