// File share modes, atomic rename replace/no-replace, and delete-on-close.
#include "win.h"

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
    DeleteFileA(b);
    DeleteFileA(c);

    if (!conflict_failed) test_fail("file: share conflict missed\n", 4);
    if (moved_no_replace) test_fail("file: rename replaced unexpectedly\n", 5);
    if (!moved_replace) test_fail("file: replace rename failed\n", 6);
    if (!c_deleted) test_fail("file: delete-on-close failed\n", 7);
    test_out("file ok\n");
    ExitProcess(0);
}
