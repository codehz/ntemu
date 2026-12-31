#include "win.h"
#include "current_sid.h"
typedef struct { WORD len, cap; DWORD pad; WORD* buf; } Unicode;
typedef struct { DWORD size, pad; HANDLE root; Unicode* name; DWORD flags, pad2; void *sd, *qos; } Attr;
#define NT __declspec(dllimport) DWORD
NT NtOpenProcessTokenEx(HANDLE, DWORD, DWORD, HANDLE*);
NT NtDuplicateToken(HANDLE, DWORD, Attr*, BYTE, DWORD, HANDLE*);
NT NtSetInformationThread(HANDLE, DWORD, void*, DWORD);
NT NtAdjustGroupsToken(HANDLE, BYTE, void*, DWORD, void*, DWORD*);
NT NtAdjustPrivilegesToken(HANDLE, BYTE, void*, DWORD, void*, DWORD*);
NT NtPrivilegeCheck(HANDLE, void*, BYTE*);
NT NtAccessCheck(void*, HANDLE, DWORD, DWORD*, void*, DWORD*, DWORD*, DWORD*);
NT NtCreateKey(HANDLE*, DWORD, Attr*, DWORD, Unicode*, DWORD, DWORD*);
NT NtOpenKey(HANDLE*, DWORD, Attr*);
NT NtDeleteKey(HANDLE);
NT NtCreateFile(HANDLE*, DWORD, Attr*, void*, void*, DWORD, DWORD, DWORD, DWORD, void*, DWORD);
NT NtOpenFile(HANDLE*, DWORD, Attr*, void*, DWORD, DWORD);
NT NtSetInformationFile(HANDLE, void*, void*, DWORD, DWORD);
NT NtQuerySecurityObject(HANDLE, DWORD, void*, DWORD, DWORD*);
NT NtQuerySystemTime(ULONG_PTR*);

#define DENIED 0xc0000022u
#define CHECK(x) do { if (!(x)) { error = __LINE__; goto cleanup; } } while (0)
#define NAME(s) {sizeof(s)-2, sizeof(s), 0, s}

static void suffix(Unicode* name, ULONG_PTR stamp) {
    for (int i = 1; i <= 16; ++i, stamp >>= 4)
        name->buf[name->len / 2 - i] = L"0123456789abcdef"[stamp & 15];
}

static DWORD remove_file(HANDLE h) {
    ULONG_PTR io[2];
    BYTE pending = 1;
    DWORD status = NtSetInformationFile(h, io, &pending, sizeof(pending), 13);
    CloseHandle(h);
    return status;
}

static int probe(Attr* key, Attr* dir, Attr* child, DWORD expected) {
    HANDLE h;
    ULONG_PTR io[2];
    DWORD status = NtOpenKey(&h, 1, key);
    if (!status) CloseHandle(h);
    if (status != expected) return __LINE__;
    status = NtOpenFile(&h, 1, dir, io, 7, 1);
    if (!status) CloseHandle(h);
    if (status != expected) return __LINE__;
    status = NtOpenFile(&h, 1, child, io, 7, 0x40);
    if (!status) CloseHandle(h);
    return status == expected ? 0 : __LINE__;
}

static int privilege(HANDLE token, BYTE expected) {
    DWORD required[] = {1, 1, 23, 0, 0}; // ALL_NECESSARY, SeChangeNotifyPrivilege
    BYTE result = 0xff;
    return !NtPrivilegeCheck(token, required, &result) && result == expected;
}

static int access_result(HANDLE token, DWORD desired, DWORD expected, DWORD mask) {
    // Owner and group are LocalSystem, not the caller. Only GENERIC_READ is allowed.
    DWORD sd[] = {0x80040001, 52, 52, 0, 20, 0x00200002, 1,
                  0x00180000, 0x80000000, 0x201, 0x05000000, 32, 544,
                  0x101, 0x05000000, 18};
    DWORD mapping[] = {5, 2, 8, 15};
    DWORD privileges[32], size = sizeof(privileges), granted = ~0u, status = ~0u;
    return !NtAccessCheck(sd, token, desired, mapping, privileges, &size, &granted, &status) &&
           status == expected && granted == mask;
}

void mainCRTStartup(void) {
    static WORD leaf[] = L"inherited";
    WORD regpath[128];
    WORD reg_len = current_user_path(regpath, 128, L"\\Registry\\User\\", L"\\NtemuSE-0000000000000000");
    static WORD dn[] = L"\\??\\C:\\NtemuSE-0000000000000000";
    Unicode dir_name = NAME(dn), key_name = {2 * reg_len, sizeof(regpath), 0, regpath}, file_name = NAME(leaf);
    // Protected DACL: inheritable GENERIC_ALL for BUILTIN\Administrators only.
    DWORD sd[] = {0x90040001, 0, 0, 0, 20, 0x00200002, 1,
                  0x00180300, 0x10000000, 0x201, 0x05000000, 32, 544};
    Attr dir = {sizeof(Attr), 0, 0, &dir_name, 64, 0, sd, 0};
    Attr key = {sizeof(Attr), 0, 0, &key_name, 64, 0, sd, 0};
    Attr file = {sizeof(Attr), 0, 0, &file_name, 64, 0, 0, 0};
    DWORD qos[] = {12, 2, 0};
    Attr attrs = {sizeof(Attr), 0, 0, 0, 0, 0, 0, qos};
    struct { DWORD count, pad; DWORD* sid; DWORD flags, reserved; } groups = {1, 0, sd + 9, 0, 0};
    DWORD priv[] = {1, 23, 0, 0};
    HANDLE primary = 0, token = 0, k = 0, d = 0, f = 0, none = 0;
    ULONG_PTR stamp, io[2];
    DWORD disposition = 0, buf[128], size, failed = 0;
    int error = 0, assigned = 0;
    CHECK(!NtQuerySystemTime(&stamp));
    suffix(&dir_name, stamp);
    suffix(&key_name, stamp);
    CHECK(!NtOpenProcessTokenEx((HANDLE)-1, 0x6e, 0, &primary));
    CHECK(!NtDuplicateToken(primary, 0x6c, &attrs, 0, 2, &token));
    CHECK(privilege(token, 1));
    CHECK(!NtAdjustPrivilegesToken(token, 0, priv, 0, 0, 0));
    CHECK(privilege(token, 0));
    priv[3] = 2;
    CHECK(!NtAdjustPrivilegesToken(token, 0, priv, 0, 0, 0));
    CHECK(privilege(token, 1));
    CHECK(access_result(token, 4, 0, 4));
    CHECK(access_result(token, 2, DENIED, 0));
    CHECK(access_result(token, 0x02000000, 0, 5));

    CHECK(!NtCreateKey(&k, 0x10001, &key, 0, 0, 1, &disposition));
    CHECK(disposition == 1);
    CHECK(!NtCreateFile(&d, 0x30003, &dir, io, 0, 0, 7, 2, 1, 0, 0));
    file.root = d;
    CHECK(!NtCreateFile(&f, 0x30001, &file, io, 0, 0, 7, 2, 0x40, 0, 0));
    CHECK(!NtQuerySecurityObject(f, 4, buf, sizeof(buf), &size));
    CHECK(size >= 52 && buf[4] == 20 && (buf[6] & 0xffff) == 1);
    CHECK((buf[7] & 0x1000) && buf[11] == 32 && buf[12] == 544);
    key.sd = dir.sd = 0;
    if ((error = probe(&key, &dir, &file, 0))) goto cleanup;
    CHECK(!NtAdjustGroupsToken(token, 0, &groups, 0, 0, 0));
    CHECK(access_result(token, 4, DENIED, 0));
    CHECK(!NtSetInformationThread((HANDLE)-2, 5, &token, sizeof(token)));
    assigned = 1;
    if ((error = probe(&key, &dir, &file, DENIED))) goto cleanup;
    CHECK(!NtSetInformationThread((HANDLE)-2, 5, &none, sizeof(none)));
    assigned = 0;
    error = probe(&key, &dir, &file, 0);

cleanup:
    if (assigned) failed |= NtSetInformationThread((HANDLE)-2, 5, &none, sizeof(none));
    if (f) failed |= remove_file(f);
    if (d) failed |= remove_file(d);
    if (k) {
        if (disposition == 1) failed |= NtDeleteKey(k);
        CloseHandle(k);
    }
    if (token) CloseHandle(token);
    if (primary) CloseHandle(primary);
    if (error) test_fail("security: assertion failed\n", error);
    if (failed) test_fail("security: cleanup failed\n", __LINE__);
    test_out("security ok\n");
    ExitProcess(0);
}
