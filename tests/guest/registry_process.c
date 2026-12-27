// A duplicate and its inherited copy must track one live key across rename.
#include "win.h"

typedef unsigned short WCHAR;
typedef struct { WORD Length, MaximumLength; DWORD pad; WCHAR* Buffer; } USTR;
typedef struct { DWORD Length, pad; HANDLE Root; USTR* Name; DWORD Attributes, pad1; void* sd; void* qos; } OA;
typedef DWORD (*CreateKey)(HANDLE*, DWORD, OA*, DWORD, USTR*, DWORD, DWORD*);
typedef DWORD (*RenameKey)(HANDLE, USTR*);
typedef DWORD (*DeleteKey)(HANDLE);
typedef DWORD (*QueryObject)(HANDLE, DWORD, void*, DWORD, DWORD*);
#define STR(s) {sizeof(s) - 2, sizeof(s), 0, s}

static void check_name(QueryObject query, HANDLE key, USTR expected) {
    unsigned long long buf[128];
    DWORD size;
    if (query(key, 1, buf, sizeof(buf), &size)) test_fail("registry_process: query failed\n", 1);
    USTR* name = (USTR*)buf;
    unsigned n = name->Length / 2, count = expected.Length / 2;
    if (n <= count || name->Buffer[n - count - 1] != L'\\') test_fail("registry_process: path missing\n", 2);
    for (unsigned i = 0; i < count; ++i)
        if (name->Buffer[n - count + i] != expected.Buffer[i]) test_fail("registry_process: stale name\n", 3);
}

void mainCRTStartup(void) {
    HANDLE lib = GetModuleHandleA("ntdll.dll");
    CreateKey create = (CreateKey)GetProcAddress(lib, "NtCreateKey");
    RenameKey rename = (RenameKey)GetProcAddress(lib, "NtRenameKey");
    DeleteKey remove = (DeleteKey)GetProcAddress(lib, "NtDeleteKey");
    QueryObject query = (QueryObject)GetProcAddress(lib, "NtQueryObject");
    if (!create || !rename || !remove || !query) test_fail("registry_process: exports missing\n", 4);
    USTR before = STR(L"NtEmuProcessKey"), after = STR(L"NtEmuChildKey");
    WCHAR digits[12];
    if (GetEnvironmentVariableW(L"NTEMU_TEST_KEY_HANDLE", digits, 12)) {
        unsigned long long value = 0;
        for (unsigned i = 0; i < 10; ++i) value = value * 10 + digits[i] - L'0';
        HANDLE key = (HANDLE)value;
        check_name(query, key, before);
        if (rename(key, &after) || !CloseHandle(key)) test_fail("registry_process: inherited rename failed\n", 5);
        ExitProcess(0);
    }

    USTR path = STR(L"\\Registry\\Machine\\Software\\NtEmuProcessKey");
    OA oa = {sizeof(OA), 0, 0, &path, 0x40, 0, 0, 0};
    HANDLE original, dup, self = GetCurrentProcess();
    DWORD disposition;
    if (create(&original, 0xf003f, &oa, 0, 0, 1, &disposition) || disposition != 1)
        test_fail("registry_process: create failed\n", 6);
    if (!DuplicateHandle(self, original, self, &dup, 0, 1, 2) || !CloseHandle(original))
        test_fail("registry_process: duplicate failed\n", 7);
    check_name(query, dup, before);
    unsigned long long value = (unsigned long long)dup;
    digits[10] = 0;
    for (int i = 9; i >= 0; --i, value /= 10) digits[i] = L'0' + value % 10;
    if (!SetEnvironmentVariableW(L"NTEMU_TEST_KEY_HANDLE", digits)) test_fail("registry_process: env failed\n", 8);
    char app[600], cmd[600];
    test_sibling(app, sizeof(app), "registry_process.exe");
    test_copy(cmd, app);
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(app, cmd, 0, 0, 1, 0, 0, 0, &si, &pi)) test_fail("registry_process: spawn failed\n", 9);
    DWORD code;
    if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess, &code) || code)
        test_fail("registry_process: child failed\n", 10);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    check_name(query, dup, after);
    if (remove(dup) || !CloseHandle(dup)) test_fail("registry_process: cleanup failed\n", 11);
    test_out("registry_process ok\n");
    ExitProcess(0);
}
