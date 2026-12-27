#include "win.h"

__declspec(dllimport) BOOL CreateDirectoryA(LPCSTR, void*);
__declspec(dllimport) BOOL RemoveDirectoryA(LPCSTR);
__declspec(dllimport) BOOL CancelIoEx(HANDLE, void*);
__declspec(dllimport) BOOL ReadDirectoryChangesW(HANDLE, void*, DWORD, BOOL, DWORD, DWORD*, void*, void*);
__declspec(dllimport) DWORD GetLastError(void);
static DWORD buf[256];
static ULONG_PTR ov[4];
static HANDLE dir, event;

static void start(DWORD size) {
    ov[3] = (ULONG_PTR)event;
    if (!ReadDirectoryChangesW(dir, buf, size, 1, 1, 0, ov, 0) && GetLastError() != 997)
        test_fail("notify submit\n", 1);
}

static void wait_status(DWORD status) {
    if (WaitForSingleObject(event, 3000) || (DWORD)ov[0] != status) test_fail("notify status\n", 2);
}

static void create(char* path) {
    HANDLE h = CreateFileA(path, 0x40000000, 7, 0, 2, 0, 0);
    if (h == INVALID_HANDLE_VALUE || !CloseHandle(h)) test_fail("create\n", 3);
}

void mainCRTStartup(void) {
    char root[600], sub[600], a[600], b[600];
    test_sibling(root, sizeof(root), "nt-dir-notify.tmp");
    test_sibling(sub, sizeof(sub), "nt-dir-notify.tmp\\sub");
    test_sibling(a, sizeof(a), "nt-dir-notify.tmp\\sub\\a");
    test_sibling(b, sizeof(b), "nt-dir-notify.tmp\\sub\\b");
    CreateDirectoryA(root, 0);
    CreateDirectoryA(sub, 0);
    DeleteFileA(a);
    DeleteFileA(b);
    dir = CreateFileA(root, 1, 7, 0, 3, 0x42000000, 0);
    event = CreateEventA(0, 1, 0, 0);
    if (dir == INVALID_HANDLE_VALUE || !event) test_fail("open\n", 4);
    start(sizeof(buf));
    create(a);
    wait_status(0);
    WORD* name = (WORD*)(buf + 3);
    if (buf[1] != 1 || buf[2] != 10 || name[3] != '\\' || name[4] != 'a') test_fail("relative\n", 5);
    if (!MoveFileExA(a, b, 0)) test_fail("move\n", 6);
    start(sizeof(buf));
    wait_status(0);
    if (buf[1] != 4 || buf[0] != 24 || buf[7] != 5 || ((WORD*)(buf + 9))[4] != 'b') test_fail("pair\n", 7);
    start(16);
    create(a);
    wait_status(0x10c);
    WIN32_FIND_DATAA data;
    HANDLE find = FindFirstFileA(a, &data);
    if (ov[1] || find == INVALID_HANDLE_VALUE) test_fail("enumerate\n", 8);
    FindClose(find);
    start(sizeof(buf));
    if (!CancelIoEx(dir, ov)) test_fail("cancel\n", 9);
    wait_status(0xc0000120);
    DWORD (*ex)(HANDLE, HANDLE, void*, void*, void*, void*, DWORD, DWORD, BYTE, DWORD) =
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtNotifyChangeDirectoryFileEx");
    if (!ex || ex(dir, event, 0, 0, ov, buf, sizeof(buf), 1, 1, 2) != 0x103) test_fail("ex\n", 10);
    DeleteFileA(b);
    wait_status(0);
    if (buf[1] != 2 || buf[20] != 10 || ((WORD*)(buf + 21))[4] != 'b') test_fail("extended\n", 11);
    CloseHandle(dir);
    CloseHandle(event);
    DeleteFileA(a);
    RemoveDirectoryA(sub);
    RemoveDirectoryA(root);
    test_out("notify ok\n");
    ExitProcess(0);
}
