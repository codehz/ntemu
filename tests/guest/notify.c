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

__declspec(dllimport) DWORD SleepEx(DWORD, BOOL);
__declspec(dllimport) HANDLE CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
static volatile DWORD calls;

static void __stdcall callback(DWORD error, DWORD bytes, void* context) {
    if (error || context != ov || bytes != ov[1] || ov[0] || buf[1] != 1 || ((WORD*)(buf + 3))[4] != 'b')
        test_fail("notify APC result\n", 12);
    ++calls;
}

static void lifecycle(char* root, char* sub, char* a, char* b) {
    char cmd[600], moved[600], outside[600], stray[600];
    test_sibling(cmd, sizeof(cmd), "notify.exe");
    test_sibling(moved, sizeof(moved), "nt-dir-notify.tmp\\new");
    test_sibling(outside, sizeof(outside), "nt-dir-detached.tmp");
    test_sibling(stray, sizeof(stray), "nt-dir-detached.tmp\\z");
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    ov[3] = 0;
    if (!ReadDirectoryChangesW(dir, buf, sizeof(buf), 1, 1, 0, ov, callback) ||
        !SetEnvironmentVariableW(L"NTEMU_DN_CHILD", L"1") ||
        !CreateProcessA(0, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) test_fail("notify child\n", 13);
    if (WaitForSingleObject(pi.hProcess, 5000) || calls || SleepEx(3000, 1) != 192 || calls != 1)
        test_fail("notify alertable\n", 14);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (!MoveFileExA(sub, moved, 0)) test_fail("move subtree\n", 15);
    char inside[600];
    test_sibling(inside, sizeof(inside), "nt-dir-notify.tmp\\new\\c");
    create(inside);
    start(sizeof(buf));
    wait_status(0);
    WORD* name = (WORD*)(buf + 3);
    if (buf[1] != 1 || name[0] != 'n' || name[4] != 'c') test_fail("new prefix\n", 16);
    DeleteFileA(inside);
    start(sizeof(buf));
    wait_status(0);
    if (!MoveFileExA(moved, outside, 0)) test_fail("detach\n", 17);
    create(stray);
    start(sizeof(buf));
    if (WaitForSingleObject(event, 50) != WAIT_TIMEOUT) test_fail("detached event\n", 18);
    if (!MoveFileExA(outside, sub, 0)) test_fail("reattach\n", 19);
    if (!CancelIoEx(dir, ov)) test_fail("detach cancel\n", 20);
    wait_status(0xc0000120);
    CloseHandle(dir);
    test_sibling(stray, sizeof(stray), "nt-dir-notify.tmp\\sub\\z");
    DeleteFileA(stray);
    dir = CreateFileA(root, 1, 7, 0, 3, 0x42000000, 0);
    HANDLE port = CreateIoCompletionPort(dir, 0, 37, 1);
    if (!port) test_fail("notify port\n", 21);
    start(sizeof(buf));
    DeleteFileA(b);
    DWORD bytes;
    ULONG_PTR key;
    void* ctx;
    if (!GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 3000) || ctx != ov || key != 37 ||
        bytes != ov[1] || ov[0] || buf[1] != 2) test_fail("delete packet\n", 22);
    start(sizeof(buf));
    if (!CloseHandle(dir) || GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 3000) ||
        GetLastError() != 995 || ctx != ov || key != 37 || bytes || ov[0] != 0xc0000120)
        test_fail("close packet\n", 23);
    DeleteFileA(a);
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT)
        test_fail("duplicate packet\n", 24);
    CloseHandle(port);
}

void mainCRTStartup(void) {
    char root[600], sub[600], a[600], b[600];
    test_sibling(root, sizeof(root), "nt-dir-notify.tmp");
    test_sibling(sub, sizeof(sub), "nt-dir-notify.tmp\\sub");
    test_sibling(a, sizeof(a), "nt-dir-notify.tmp\\sub\\a");
    test_sibling(b, sizeof(b), "nt-dir-notify.tmp\\sub\\b");
    WORD child[4];
    if (GetEnvironmentVariableW(L"NTEMU_DN_CHILD", child, 4)) {
        create(b);
        ExitProcess(0);
    }
    CreateDirectoryA(root, 0);
    CreateDirectoryA(sub, 0);
    DeleteFileA(a);
    DeleteFileA(b);
    dir = CreateFileA(root, 1, 7, 0, 3, 0x42000000, 0);
    event = CreateEventA(0, 1, 0, 0);
    if (dir == INVALID_HANDLE_VALUE || !event) test_fail("open\n", 4);
    start(sizeof(buf));
    if (WaitForSingleObject(dir, 0) != WAIT_TIMEOUT) test_fail("directory pending\n", 25);
    create(a);
    if (WaitForSingleObject(dir, 3000)) test_fail("directory completion\n", 26);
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
    lifecycle(root, sub, a, b);
    CloseHandle(event);
    RemoveDirectoryA(sub);
    RemoveDirectoryA(root);
    test_out("notify ok\n");
    ExitProcess(0);
}
