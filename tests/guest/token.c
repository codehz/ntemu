#include "win.h"

__declspec(dllimport) DWORD NtOpenProcessTokenEx(HANDLE, DWORD, DWORD, HANDLE*);
__declspec(dllimport) DWORD NtOpenThreadToken(HANDLE, DWORD, BOOL, HANDLE*);
__declspec(dllimport) DWORD NtDuplicateToken(HANDLE, DWORD, void*, BOOL, DWORD, HANDLE*);
__declspec(dllimport) DWORD NtSetInformationThread(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtQueryInformationToken(HANDLE, DWORD, void*, DWORD, DWORD*);
__declspec(dllimport) DWORD NtSetInformationToken(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtAdjustGroupsToken(HANDLE, BYTE, void*, DWORD, void*, DWORD*);
__declspec(dllimport) DWORD NtAccessCheck(void*, HANDLE, DWORD, DWORD*, void*, DWORD*, DWORD*, DWORD*);
typedef DWORD (*QueryAttributes)(HANDLE, void*, DWORD, void*, DWORD, DWORD*);

static DWORD query(HANDLE token, DWORD cls) {
    DWORD result, len;
    if (NtQueryInformationToken(token, cls, &result, 4, &len) || len != 4) test_fail("query\n", 1);
    return result;
}

typedef struct { DWORD* sid; DWORD attributes; } Group;
typedef struct { DWORD count; Group groups[12]; DWORD storage[64]; } Groups;

static void check_logon(HANDLE primary, HANDLE copy) {
    Groups all, logon;
    DWORD need, len;
    if (NtQueryInformationToken(primary, 2, 0, 0, &need) != 0xc0000023 || need > sizeof(all) ||
        NtQueryInformationToken(primary, 2, &all, need, &len) || len != need || all.count > 12 ||
        NtQueryInformationToken(copy, 28, &logon, sizeof(logon), &len) || logon.count != 1)
        test_fail("logon query\n", 12);
    DWORD* sid = logon.groups[0].sid;
    if (sid[0] != 0x301 || sid[1] != 0x05000000 || sid[2] != 5 || logon.groups[0].attributes != 0xc0000007)
        test_fail("logon SID\n", 13);
    DWORD found = 0;
    for (DWORD i = 0; i < all.count; ++i) {
        if (!(all.groups[i].attributes & 0xc0000000)) continue;
        if (all.groups[i].attributes != logon.groups[0].attributes) test_fail("logon flags\n", 14);
        for (DWORD j = 0; j < 5; ++j)
            if (all.groups[i].sid[j] != sid[j]) test_fail("logon copy\n", 15);
        ++found;
    }
    if (found != 1) test_fail("logon group count\n", 16);
    logon.groups[0].attributes = 0;
    if (NtAdjustGroupsToken(copy, 0, &logon, 0, 0, 0) != 0xc000005d)
        test_fail("mandatory logon group\n", 17);
    // A DACL granting access only to this logon must match the duplicate.
    DWORD sd[] = {0x80040001, 56, 56, 0, 20, 0x00240002, 1, 0x001c0000, 6,
                  sid[0], sid[1], sid[2], sid[3], sid[4], 0x101, 0x05000000, 18};
    DWORD mapping[] = {4, 2, 8, 15}, priv[8], granted, status;
    len = sizeof(priv);
    if (NtAccessCheck(sd, copy, 6, mapping, priv, &len, &granted, &status) || status || granted != 6)
        test_fail("logon ACL\n", 18);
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
    if (NtOpenProcessTokenEx((HANDLE)-1, 0x4e, 0, &primary) || query(primary, 8) != 1)
        test_fail("primary\n", 3);
    DWORD release = 0;
    if (NtDuplicateToken(primary, 0x100, attrs, 0, 2, &copy) ||
        NtSetInformationToken(copy, 14, &release, sizeof(release)) != 0xc0000061)
        test_fail("session reference privilege\n", 20);
    CloseHandle(copy);
    ULONG_PTR claims[2] = {~0ull, ~0ull};
    DWORD need;
    QueryAttributes attributes = (QueryAttributes)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                               "NtQuerySecurityAttributesToken");
    if (!attributes || attributes(primary, 0, 0, 0, 0, &need) != 0xc0000023 || need != sizeof(claims) ||
        attributes(primary, 0, 0, claims, need, &need) || claims[0] != 1 || claims[1])
        test_fail("unpackaged token claims\n", 10);
    claims[0] = claims[1] = ~0ull;
    if (NtQueryInformationToken(primary, 39, 0, 0, &need) != 0xc0000023 || need != sizeof(claims) ||
        NtQueryInformationToken(primary, 39, claims, need, &need) || claims[0] != 1 || claims[1])
        test_fail("token security attributes\n", 19);
    typedef DWORD (*PackageName)(HANDLE, DWORD*, WORD*);
    PackageName package = (PackageName)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetPackageFullName");
    WORD name[128];
    need = 128;
    if (!package || package((HANDLE)-1, &need, name) != 15700) // APPMODEL_ERROR_NO_PACKAGE
        test_fail("unpackaged process\n", 20);
    ULONG_PTR filter[] = {0x00080006, (ULONG_PTR)L"app"};
    if (attributes(primary, filter, 1, claims, sizeof(claims), &need) != 0xc0000225)
        test_fail("missing token claim\n", 11);
    if (NtSetInformationThread(self, 5, &primary, 8) != 0xc00000a8) test_fail("bad type\n", 4);
    if (NtDuplicateToken(primary, 0, attrs, 0, 2, &copy) || NtSetInformationThread(self, 5, &copy, 8))
        test_fail("assign\n", 5);
    check_logon(primary, copy);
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
