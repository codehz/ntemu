#include "win.h"

__declspec(dllimport) DWORD NtOpenProcessTokenEx(HANDLE, DWORD, DWORD, HANDLE*);
__declspec(dllimport) DWORD NtOpenThreadToken(HANDLE, DWORD, BOOL, HANDLE*);
__declspec(dllimport) DWORD NtDuplicateToken(HANDLE, DWORD, void*, BOOL, DWORD, HANDLE*);
__declspec(dllimport) DWORD NtSetInformationThread(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtQueryInformationToken(HANDLE, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*QueryAttributes)(HANDLE, void*, DWORD, void*, DWORD, DWORD*);

static DWORD query(HANDLE token, DWORD cls) {
    DWORD result, len;
    if (NtQueryInformationToken(token, cls, &result, 4, &len) || len != 4) test_fail("query\n", 1);
    return result;
}

static DWORD __stdcall isolated(void* arg) {
    HANDLE h;
    if (query((HANDLE)-6, 8) != 1 || NtOpenThreadToken((HANDLE)-2, 8, 0, &h) != 0xc000007c)
        test_fail("thread isolation\n", 2);
    return 0;
}

void mainCRTStartup(void) {
    HANDLE self = (HANDLE)-2, primary, copy, opened, empty = 0;
    DWORD qos[3] = {12, 2, 0};
    ULONG_PTR attrs[6] = {48, 0, 0, 0, 0, (ULONG_PTR)qos};
    if (NtOpenProcessTokenEx((HANDLE)-1, 14, 0, &primary) || query(primary, 8) != 1)
        test_fail("primary\n", 3);
    ULONG_PTR claims[2] = {~0ull, ~0ull};
    DWORD need;
    QueryAttributes attributes = (QueryAttributes)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                               "NtQuerySecurityAttributesToken");
    if (!attributes || attributes(primary, 0, 0, 0, 0, &need) != 0xc0000023 || need != sizeof(claims) ||
        attributes(primary, 0, 0, claims, need, &need) || claims[0] != 1 || claims[1])
        test_fail("unpackaged token claims\n", 10);
    ULONG_PTR filter[] = {0x00080006, (ULONG_PTR)L"app"};
    if (attributes(primary, filter, 1, claims, sizeof(claims), &need) != 0xc0000225)
        test_fail("missing token claim\n", 11);
    if (NtSetInformationThread(self, 5, &primary, 8) != 0xc00000a8) test_fail("bad type\n", 4);
    if (NtDuplicateToken(primary, 0, attrs, 0, 2, &copy) || NtSetInformationThread(self, 5, &copy, 8))
        test_fail("assign\n", 5);
    CloseHandle(copy);
    if (query((HANDLE)-6, 8) != 2 || query((HANDLE)-5, 9) != 2 || query((HANDLE)-4, 8) != 1 ||
        NtOpenThreadToken(self, 8, 0, &opened)) test_fail("effective\n", 6);
    if (NtDuplicateToken(opened, 0, attrs, 0, 2, &copy) != 0xc0000022 ||
        NtSetInformationThread(self, 5, &opened, 8) != 0xc0000022) test_fail("access\n", 7);
    HANDLE t = CreateThread(0, 0, isolated, 0, 0, 0);
    if (!t || WaitForSingleObject(t, 5000)) test_fail("worker\n", 8);
    if (NtSetInformationThread(self, 5, &empty, 8) || query(opened, 8) != 2) test_fail("revert\n", 9);
    isolated(0);
    CloseHandle(t);
    CloseHandle(opened);
    CloseHandle(primary);
    test_out("token ok\n");
    ExitProcess(0);
}
