// Directory enumeration through FindFirstFileA and direct NtQueryDirectoryFile/Ex.
#include "win.h"

typedef struct {
    WORD Length, MaximumLength;
    DWORD pad;
    unsigned short* Buffer;
} USTR;

typedef struct {
    unsigned long long status;
    unsigned long long info;
} IOSB;

typedef DWORD (*PfnQueryDir)(HANDLE file, HANDLE event, void* apc, void* ctx, IOSB* iosb, void* buf,
                             DWORD len, DWORD cls, BOOL single, USTR* name, BOOL restart);
typedef DWORD (*PfnQueryDirEx)(HANDLE file, HANDLE event, void* apc, void* ctx, IOSB* iosb, void* buf,
                               DWORD len, DWORD cls, DWORD flags, USTR* name);

static int dir_name_eq(const char* a, const char* b) {
    while (*a && *b) {
        if (*a++ != *b++) return 0;
    }
    return *a == *b;
}

static void dir_prefix(char* dst, DWORD cap) {
    char full[600];
    DWORD n = GetModuleFileNameA(0, full, sizeof(full));
    if (n == 0 || n >= sizeof(full)) test_fail("dir: module path failed\n", 90);
    DWORD slash = n;
    while (slash > 0 && full[slash - 1] != '\\' && full[slash - 1] != '/') --slash;
    if (slash >= cap) test_fail("dir: prefix too long\n", 91);
    for (DWORD i = 0; i < slash; ++i) dst[i] = full[i];
    dst[slash] = 0;
}

static void dir_copy_entry_name(const unsigned char* entry, DWORD name_offset, char* out, DWORD cap) {
    DWORD bytes = *(const DWORD*)(entry + 60);
    DWORD chars = bytes / 2;
    if (chars + 1 > cap) test_fail("dir: entry name too long\n", 92);
    const unsigned short* src = (const unsigned short*)(entry + name_offset);
    for (DWORD i = 0; i < chars; ++i) out[i] = (char)src[i];
    out[chars] = 0;
}

void mainCRTStartup(void) {
    void* ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) test_fail("dir: ntdll missing\n", 1);
    PfnQueryDir query = (PfnQueryDir)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    PfnQueryDirEx query_ex = (PfnQueryDirEx)GetProcAddress(ntdll, "NtQueryDirectoryFileEx");
    if (!query || !query_ex) test_fail("dir: directory entries missing\n", 2);

    char a[600], b[600], noext[600], pattern[600], all_pattern[600], none[600], dir[600];
    test_sibling(a, sizeof(a), "nt-dir-a.tmp");
    test_sibling(b, sizeof(b), "nt-dir-b.tmp");
    test_sibling(noext, sizeof(noext), "nt-dir-noext");
    test_sibling(pattern, sizeof(pattern), "nt-dir-*.tmp");
    test_sibling(all_pattern, sizeof(all_pattern), "nt-dir-*.*");
    test_sibling(none, sizeof(none), "nt-dir-none-*.tmp");
    dir_prefix(dir, sizeof(dir));
    DeleteFileA(a);
    DeleteFileA(b);
    DeleteFileA(noext);

    HANDLE ha = CreateFileA(a, 0xC0000000, 7, 0, 2, 0, 0);
    HANDLE hb = CreateFileA(b, 0xC0000000, 7, 0, 2, 0, 0);
    HANDLE hn = CreateFileA(noext, 0xC0000000, 7, 0, 2, 0, 0);
    if (ha == INVALID_HANDLE_VALUE || hb == INVALID_HANDLE_VALUE || hn == INVALID_HANDLE_VALUE)
        test_fail("dir: fixture create failed\n", 3);
    DWORD written = 0;
    WriteFile(ha, "abc", 3, &written, 0);
    WriteFile(hb, "hello", 5, &written, 0);
    WriteFile(hn, "x", 1, &written, 0);
    CloseHandle(ha);
    CloseHandle(hb);
    CloseHandle(hn);

    WIN32_FIND_DATAA fd;
    HANDLE find = FindFirstFileA(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) test_fail("dir: FindFirstFile failed\n", 4);
    int saw_a = 0, saw_b = 0, count = 0;
    for (;;) {
        ++count;
        if (dir_name_eq(fd.cFileName, "nt-dir-a.tmp")) {
            saw_a = 1;
            if (fd.nFileSizeLow != 3) test_fail("dir: a size mismatch\n", 5);
        } else if (dir_name_eq(fd.cFileName, "nt-dir-b.tmp")) {
            saw_b = 1;
            if (fd.nFileSizeLow != 5) test_fail("dir: b size mismatch\n", 6);
        } else {
            test_fail("dir: unexpected wildcard match\n", 7);
        }
        if (fd.dwFileAttributes & 0x10) test_fail("dir: file marked directory\n", 8);
        if (!FindNextFileA(find, &fd)) break;
    }
    FindClose(find);
    if (count != 2 || !saw_a || !saw_b) test_fail("dir: wildcard enumeration mismatch\n", 9);

    HANDLE nofind = FindFirstFileA(none, &fd);
    if (nofind != INVALID_HANDLE_VALUE) {
        FindClose(nofind);
        test_fail("dir: unmatched pattern succeeded\n", 10);
    }

    int saw_noext = 0, all_count = 0;
    find = FindFirstFileA(all_pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) test_fail("dir: all-pattern FindFirstFile failed\n", 11);
    for (;;) {
        ++all_count;
        if (dir_name_eq(fd.cFileName, "nt-dir-noext")) saw_noext = 1;
        if (!FindNextFileA(find, &fd)) break;
    }
    FindClose(find);
    if (all_count != 3 || !saw_noext) test_fail("dir: all-pattern mismatch\n", 12);

    HANDLE hdir = CreateFileA(dir, 0x1 /*FILE_LIST_DIRECTORY*/, 7, 0, 3 /*OPEN_EXISTING*/,
                              0x02000000 /*FILE_FLAG_BACKUP_SEMANTICS*/, 0);
    if (hdir == INVALID_HANDLE_VALUE) test_fail("dir: open directory failed\n", 11);

    unsigned long long buf[160];
    IOSB iosb = {0, 0};
    DWORD st = query(hdir, 0, 0, 0, &iosb, buf, sizeof(buf), 1 /*FileDirectoryInformation*/, 0, 0, 1);
    if (st != 0 || iosb.status != 0 || iosb.info == 0) test_fail("dir: direct query failed\n", 12);
    unsigned char* p = (unsigned char*)buf;
    DWORD entries = 0;
    for (;;) {
        DWORD next = *(DWORD*)p;
        DWORD nlen = *(DWORD*)(p + 60);
        if (nlen == 0 || (nlen & 1)) test_fail("dir: bad entry name length\n", 13);
        ++entries;
        if (!next) break;
        if ((next & 7) || next > iosb.info)
            test_fail("dir: bad next offset\n", 14);
        p += next;
        if ((unsigned char*)p >= (unsigned char*)buf + iosb.info) test_fail("dir: offset past buffer\n", 15);
    }
    if (entries == 0) test_fail("dir: no entries returned\n", 16);

    // Draining with RestartScan=false must eventually report STATUS_NO_MORE_FILES.
    int guard = 0;
    for (;;) {
        iosb.status = 0;
        st = query(hdir, 0, 0, 0, &iosb, buf, sizeof(buf), 1, 0, 0, 0);
        if (st == 0x80000006u) break;
        if (st != 0 || ++guard > 100) test_fail("dir: drain failed\n", 17);
    }
    CloseHandle(hdir);

    // Ex form: single-entry queries with restart and FileBothDirectoryInformation.
    hdir = CreateFileA(dir, 0x1, 7, 0, 3, 0x02000000, 0);
    if (hdir == INVALID_HANDLE_VALUE) test_fail("dir: reopen directory failed\n", 18);
    char first_name[64], next_name[64], restart_name[64];
    st = query_ex(hdir, 0, 0, 0, &iosb, buf, sizeof(buf), 3 /*FileBothDirectoryInformation*/, 3, 0);
    if (st != 0 || iosb.info == 0) test_fail("dir: ex query failed\n", 19);
    p = (unsigned char*)buf;
    if (*(DWORD*)p != 0 || *(DWORD*)(p + 60) == 0) test_fail("dir: ex single entry malformed\n", 20);
    dir_copy_entry_name(p, 94, first_name, sizeof(first_name));

    st = query_ex(hdir, 0, 0, 0, &iosb, buf, sizeof(buf), 3, 2 /*RETURN_SINGLE_ENTRY*/, 0);
    if (st != 0 || iosb.info == 0) test_fail("dir: ex next failed\n", 21);
    p = (unsigned char*)buf;
    if (*(DWORD*)p != 0 || *(DWORD*)(p + 60) == 0) test_fail("dir: ex next malformed\n", 22);
    dir_copy_entry_name(p, 94, next_name, sizeof(next_name));
    if (dir_name_eq(first_name, next_name)) test_fail("dir: enumeration did not advance\n", 23);

    st = query_ex(hdir, 0, 0, 0, &iosb, buf, sizeof(buf), 3, 3 /*RESTART | SINGLE*/, 0);
    if (st != 0 || iosb.info == 0) test_fail("dir: ex restart failed\n", 24);
    p = (unsigned char*)buf;
    dir_copy_entry_name(p, 94, restart_name, sizeof(restart_name));
    if (!dir_name_eq(first_name, restart_name)) test_fail("dir: restart did not rewind\n", 25);
    CloseHandle(hdir);

    DeleteFileA(a);
    DeleteFileA(b);
    DeleteFileA(noext);
    test_out("dir ok\n");
    ExitProcess(0);
}
