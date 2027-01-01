#include "win.h"

typedef struct { WORD len, cap; WORD* buf; } Unicode;
typedef struct { DWORD size; HANDLE root; Unicode* name; DWORD flags; void *sd, *qos; } Attr;
#define NT __declspec(dllimport) DWORD
NT NtCreateDirectoryObject(HANDLE*, DWORD, Attr*);
NT NtOpenDirectoryObject(HANDLE*, DWORD, Attr*);
NT NtCreateSymbolicLinkObject(HANDLE*, DWORD, Attr*, Unicode*);
NT NtOpenSymbolicLinkObject(HANDLE*, DWORD, Attr*);
NT NtQueryDirectoryObject(HANDLE, void*, DWORD, BYTE, BYTE, DWORD*, DWORD*);
NT NtCreateEvent(HANDLE*, DWORD, Attr*, DWORD, BYTE);
NT NtOpenEvent(HANDLE*, DWORD, Attr*);
NT NtQueryEvent(HANDLE, DWORD, void*, DWORD, DWORD*);
NT NtQuerySecurityObject(HANDLE, DWORD, void*, DWORD, DWORD*);
NT NtSetSecurityObject(HANDLE, DWORD, void*);
NT NtCreateFile(HANDLE*, DWORD, Attr*, ULONG_PTR*, void*, DWORD, DWORD, DWORD, DWORD, void*, DWORD);
#define CHECK(x) do { if (!(x)) test_fail("namespace failed\n", __LINE__); } while (0)
#define BASE L"\\Sessions\\1\\BaseNamedObjects\\ntemu-ns"
#define STR(s) {sizeof(s)-2, sizeof(s), s}
#define OA(root, s) {sizeof(Attr), root, &(Unicode)STR(s), 0, 0, 0}

static BOOL equals(Unicode name, const WORD* text) {
    DWORD i = 0;
    for (; text[i]; ++i)
        if (i >= name.len / 2 || name.buf[i] != text[i]) return 0;
    return name.len == 2 * i;
}

void mainCRTStartup(void) {
    Attr full = OA(0, BASE L"\\Item");
    HANDLE h;
    WORD env[4];
    if (GetEnvironmentVariableW(L"NTEMU_NS_CHILD", env, 4)) {
        CHECK(!NtOpenEvent(&h, 2, &full) && SetEvent(h));
        ExitProcess(0);
    }
    {
        #define PIPE_PACKAGE L"\\AppContainerNamedObjects\\S-1-15-2-1-2-3-4-5-6-7"
        Attr dir = OA(0, L"\\Device\\NamedPipe\\Sessions\\1" PIPE_PACKAGE);
        Attr other = OA(0, L"\\Device\\NamedPipe\\Sessions\\0" PIPE_PACKAGE);
        HANDLE first, second;
        ULONG_PTR io[2];
        CHECK(NtCreateFile(&h, 2, &other, io, 0, 0, 3, 3, 1, 0, 0) == 0xc000003a);
        CHECK(!NtCreateFile(&first, 0x1f0006, &dir, io, 0, 0, 3, 3, 1, 0, 0) && first && io[1] == 2);
        CHECK(NtCreateFile(&h, 2, &dir, io, 0, 0, 3, 2, 1, 0, 0) == 0xc0000035);
        CHECK(!NtCreateFile(&second, 0x20002, &dir, io, 0, 0, 3, 1, 1, 0, 0) && io[1] == 1);
        DWORD deny[] = {0x80040001,0,0,0,20, 0x001c0002,1,
                        0x00140001,2,0x101,0x01000000,0};
        CHECK(!NtSetSecurityObject(first, 4, deny) && CloseHandle(first));
        CHECK(NtCreateFile(&h, 2, &dir, io, 0, 0, 3, 1, 1, 0, 0) == 0xc0000022);
        CHECK(CloseHandle(second));
        CHECK(NtCreateFile(&h, 2, &dir, io, 0, 0, 3, 1, 1, 0, 0) == 0xc0000034);
    }
    {
        Attr nodes = OA(0, L"\\DriverStore\\Nodes");
        CHECK(!NtOpenDirectoryObject(&h, 1, &nodes) && CloseHandle(h));
        Attr drivers = OA(0, L"\\Driver");
        CHECK(NtOpenDirectoryObject(&h, 4, &drivers) == 0xc0000022);
        CHECK(!NtOpenDirectoryObject(&h, 3, &drivers));
        Unicode data[40];
        DWORD cursor = 0, bytes, found = 0;
        CHECK(!NtQueryDirectoryObject(h, data, sizeof(data), 0, 1, &cursor, &bytes));
        for (DWORD i = 0; i < cursor; i++) {
            Unicode name = data[i * 2], type = data[i * 2 + 1];
            if (!equals(type, L"Driver")) continue;
            if (equals(name, L"AFD")) found |= 1;
            if (equals(name, L"nsiproxy")) found |= 2;
        }
        CHECK(found == 3 && CloseHandle(h));
    }
    Attr packages = OA(0, L"\\Sessions\\0\\AppContainerNamedObjects");
    CHECK(!NtOpenDirectoryObject(&h, 1, &packages) && CloseHandle(h));
    Attr desktop = OA(0, L"\\Sessions\\1\\AppContainerNamedObjects");
    CHECK(!NtOpenDirectoryObject(&h, 1, &desktop) && CloseHandle(h));
    {
        Attr dir = OA(0, L"\\Sessions\\1\\AppContainerNamedObjects\\ntemu-label");
        HANDLE creator, reader;
        CHECK(!NtCreateDirectoryObject(&creator, 0xf000f, &dir));
        CHECK(!NtOpenDirectoryObject(&reader, 0x20001, &dir));
        DWORD label[] = {0x80100001,0,0,20,0, 0x001c0002,1,
                         0x00140011,1,0x101,0x10000000,0x1000};
        CHECK(NtSetSecurityObject(reader, 16, label) == 0xc0000022);
        CHECK(!NtSetSecurityObject(creator, 16, label));
        DWORD info[32], size;
        CHECK(!NtQuerySecurityObject(reader, 16, info, sizeof(info), &size));
        CHECK(info[3] == 20 && info[11] == 0x1000);
        DWORD deny[] = {0x80040001,0,0,0,20, 0x001c0002,1,
                        0x00140001,4,0x101,0x01000000,0};
        CHECK(!NtSetSecurityObject(creator, 4, deny));
        CHECK(NtOpenDirectoryObject(&h, 4, &dir) == 0xc0000022);
        CHECK(CloseHandle(reader) && CloseHandle(creator));
    }
    Attr commit = OA(0, L"\\KernelObjects\\MaximumCommitCondition");
    DWORD info[2];
    CHECK(!NtOpenEvent(&h, 0x100001, &commit));
    CHECK(!NtQueryEvent(h, 0, info, sizeof(info), 0) && !info[0] && !info[1]);
    CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT && CloseHandle(h));
    CHECK(!NtOpenEvent(&h, 0x100001, &commit) && CloseHandle(h));
    HANDLE root, ev, alias, a, b;
    Attr dir = OA(0, BASE);
    CHECK(!NtCreateDirectoryObject(&root, 15, &dir));
    Attr item = OA(root, L"Item"), lower = OA(root, L"item");
    CHECK(!NtCreateEvent(&ev, 0x1f0003, &item, 0, 0));
    CHECK(NtOpenEvent(&h, 2, &lower) == 0xc0000034);
    lower.flags = 64;
    CHECK(!NtOpenEvent(&h, 2, &lower) && CloseHandle(h));
    {
        // DACL updates affect new opens, not the creator's granted rights.
        DWORD buf[128], size = 0;
        CHECK(!NtQuerySecurityObject(ev, 4, buf, sizeof(buf), &size));
        CHECK(size >= 28 && buf[4] == 20 && (buf[6] & 0xffff));
        // Self-relative descriptor, one deny ACE for Everyone (S-1-1-0).
        DWORD deny[] = {0x80040001, 0, 0, 0, 20, 0x001c0002, 1,
                        0x00140001, 0x10000000, 0x101, 0x01000000, 0};
        CHECK(!NtSetSecurityObject(ev, 4, deny));
        CHECK(NtOpenEvent(&h, 0x100001, &lower) == 0xc0000022);
        CHECK(NtOpenEvent(&h, 0x100000, &lower) == 0xc0000022);
        deny[7] = 0x00140000; // ACCESS_ALLOWED_ACE
        deny[8] = 0xa0000000; // GENERIC_READ | GENERIC_EXECUTE
        CHECK(!NtSetSecurityObject(ev, 4, deny));
        CHECK(NtOpenEvent(&h, 2, &lower) == 0xc0000022);
        CHECK(!NtOpenEvent(&h, 0x100001, &lower) && CloseHandle(h));
        CHECK(!NtOpenEvent(&h, 0x80000000, &lower));
        CHECK(!SetEvent(h));
        CHECK(!NtQueryEvent(h, 0, info, sizeof(info), 0) && CloseHandle(h));
        // A handle opened with only synchronize lacks WRITE_DAC.
        HANDLE sync_only;
        CHECK(!NtOpenEvent(&sync_only, 0x100000, &lower));
        CHECK(NtSetSecurityObject(sync_only, 4, deny) == 0xc0000022);
        CHECK(NtQueryEvent(sync_only, 0, info, sizeof(info), 0) == 0xc0000022);
        CHECK(!NtSetSecurityObject(ev, 4, buf));
        CloseHandle(sync_only);
    }
    CHECK(NtOpenDirectoryObject(&h, 1, &item) == 0xc0000024);
    Attr link = OA(root, L"alias");
    CHECK(!NtCreateSymbolicLinkObject(&alias, 1, &link, full.name));
    CHECK(!NtOpenSymbolicLinkObject(&h, 1, &link) && CloseHandle(h));
    CHECK(!NtOpenEvent(&h, 2, &link) && CloseHandle(h));
    Attr first = OA(root, L"a"), second = OA(root, L"b");
    Unicode ta = STR(BASE L"\\a"), tb = STR(BASE L"\\b");
    CHECK(!NtCreateSymbolicLinkObject(&a, 1, &first, &tb));
    CHECK(!NtCreateSymbolicLinkObject(&b, 1, &second, &ta));
    CHECK(NtOpenEvent(&h, 2, &first) == 0xc0000280);
    Unicode entries[40];
    DWORD ctx = 0, size;
    CHECK(!NtQueryDirectoryObject(root, entries, sizeof(entries), 0, 1, &ctx, &size));
    CHECK(ctx == 4 && entries[6].len && !entries[8].buf);
    Attr local = OA(0, L"\\Sessions\\1\\BaseNamedObjects\\Local\\ntemu-ns\\Item");
    CHECK(!NtOpenEvent(&h, 2, &local) && CloseHandle(h));
    Attr global = OA(0, L"\\Sessions\\1\\BaseNamedObjects\\Global\\ntemu-ns");
    CHECK(NtOpenDirectoryObject(&h, 1, &global) == 0xc0000034);
    CHECK(!NtCreateEvent(&h, 2, &global, 0, 0));
    Attr other = OA(0, L"\\BaseNamedObjects\\ntemu-ns");
    HANDLE g;
    CHECK(!NtOpenEvent(&g, 2, &other) && CloseHandle(g) && CloseHandle(h));
    CHECK(CloseHandle(a) && CloseHandle(b) && CloseHandle(alias) && CloseHandle(root));
    char cmd[600];
    test_sibling(cmd, sizeof(cmd), "namespace.exe");
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    CHECK(SetEnvironmentVariableW(L"NTEMU_NS_CHILD", L"1"));
    CHECK(CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi));
    CHECK(!WaitForSingleObject(pi.hProcess, 5000) && !WaitForSingleObject(ev, 0));
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(CloseHandle(ev));
    CHECK(NtOpenDirectoryObject(&h, 1, &dir) == 0xc0000034);
    test_out("namespace ok\n");
    ExitProcess(0);
}
