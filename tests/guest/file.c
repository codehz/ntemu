// File share modes, atomic rename replace/no-replace, and delete-on-close.
#include "win.h"
__declspec(dllimport) BOOL CopyFileA(const char*, const char*, BOOL);

static void check_identity(const char* a, const char* b) {
    DWORD (*set)(HANDLE, void*, void*, DWORD, DWORD) = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationFile");
    DWORD (*query)(HANDLE, void*, void*, DWORD, DWORD) = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationFile");
    HANDLE src = CreateFileA(a, 0xc0010000, 7, 0, 2, 0, 0);
    HANDLE other = CreateFileA(a, 0x80000000, 7, 0, 3, 0, 0);
    HANDLE dest = CreateFileA(b, 0x80000000, 3, 0, 2, 0, 0);
    DWORD n;
    char ch;
    if (!set || !query || dest == INVALID_HANDLE_VALUE || !WriteFile(src, "ab", 2, &n, 0) || n != 2 ||
        !ReadFile(other, &ch, 1, &n, 0) || n != 1 || ch != 'a') test_fail("independent offsets\n", 8);
    if (MoveFileExA(a, b, 1)) test_fail("replace without delete sharing\n", 9);
    CloseHandle(dest);
    dest = CreateFileA(b, 0x80010000, 7, 0, 3, 0, 0);
    if (!MoveFileExA(a, b, 1)) test_fail("shared replace\n", 10);
    ULONG_PTR iosb[2];
    struct { DWORD bytes; WORD path[600]; } name;
    if (query(other, iosb, &name, sizeof(name), 9) || name.bytes < 10 || name.path[name.bytes / 2 - 5] != 'b' ||
        !ReadFile(other, &ch, 1, &n, 0) || n != 1 || ch != 'b') test_fail("renamed open\n", 11);
    BYTE remove = 1;
    if (set(dest, iosb, &remove, 1, 13) || !CloseHandle(dest)) test_fail("old target\n", 12);
    if (set(src, iosb, &remove, 1, 13)) test_fail("set pending\n", 13);
    HANDLE h = CreateFileA(b, 0x80000000, 7, 0, 3, 0, 0);
    if (h != INVALID_HANDLE_VALUE) test_fail("pending reopen\n", 14);
    remove = 0;
    if (set(src, iosb, &remove, 1, 13)) test_fail("clear pending\n", 15);
    CloseHandle(src);
    CloseHandle(other);
    h = CreateFileA(b, 0x80000000, 7, 0, 3, 0, 0);
    if (!ReadFile(h, &ch, 1, &n, 0) || n != 1 || ch != 'a') test_fail("replacement lost\n", 16);
    CloseHandle(h);
    DeleteFileA(b);
}

void mainCRTStartup(void) {
    char a[600], b[600], c[600];
    test_sibling(a, sizeof(a), "nt-file-a.tmp");
    test_sibling(b, sizeof(b), "nt-file-b.tmp");
    test_sibling(c, sizeof(c), "nt-file-c.tmp");

    HANDLE ha = CreateFileA(a, 0xC0000000, 7, 0, 2 /*CREATE_ALWAYS*/, 0, 0);
    if (ha == INVALID_HANDLE_VALUE) test_fail("file: create a failed\n", 1);
    DWORD written = 0;
    WriteFile(ha, "hello", 5, &written, 0);

    HANDLE hc = CreateFileA(c, 0xC0000000, 7, 0, 2, FILE_FLAG_DELETE_ON_CLOSE, 0);
    if (hc == INVALID_HANDLE_VALUE) test_fail("file: create c failed\n", 2);

    // The open handle on a wants write access; a new handle with share=0 must conflict.
    HANDLE conflict = CreateFileA(a, 0x40000000, 0, 0, 3 /*OPEN_EXISTING*/, 0, 0);
    BOOL conflict_failed = conflict == INVALID_HANDLE_VALUE;
    if (!conflict_failed) CloseHandle(conflict);

    HANDLE hb = CreateFileA(b, 0xC0000000, 7, 0, 2, 0, 0);
    if (hb == INVALID_HANDLE_VALUE) test_fail("file: create b failed\n", 3);
    CloseHandle(hb);

    BOOL moved_no_replace = MoveFileExA(b, a, 0);
    BOOL moved_replace = MoveFileExA(b, a, 1 /*REPLACE_EXISTING*/);
    CloseHandle(hc);
    BOOL c_deleted = GetFileAttributesA(c) == 0xFFFFFFFF;
    CloseHandle(ha);
    DeleteFileA(a);
    hb = CreateFileA(b, 0x40000000, 7, 0, 2, 0, 0);
    if (hb == INVALID_HANDLE_VALUE || !WriteFile(hb, "hello", 5, &written, 0) || !CloseHandle(hb))
        test_fail("file: copy source\n", 19);
    if (!CopyFileA(b, a, 1) || CopyFileA(b, a, 1)) test_fail("file: copy collision\n", 17);
    ha = CreateFileA(a, 0x80000000, 7, 0, 3, 0, 0);
    char copied[6];
    if (!ReadFile(ha, copied, sizeof(copied), &written, 0) || written != 5 ||
        copied[0] != 'h' || copied[1] != 'e' || copied[2] != 'l' || copied[3] != 'l' || copied[4] != 'o')
        test_fail("file: copy content\n", 18);
    CloseHandle(ha);
    DeleteFileA(a);
    DeleteFileA(b);
    DeleteFileA(c);

    if (!conflict_failed) test_fail("file: share conflict missed\n", 4);
    if (moved_no_replace) test_fail("file: rename replaced unexpectedly\n", 5);
    if (!moved_replace) test_fail("file: replace rename failed\n", 6);
    if (!c_deleted) test_fail("file: delete-on-close failed\n", 7);
    check_identity(a, b);
    test_out("file ok\n");
    ExitProcess(0);
}
