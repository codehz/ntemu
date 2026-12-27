#include "win.h"

__declspec(dllimport) HANDLE __stdcall CreateFileMappingA(HANDLE, void*, DWORD, DWORD, DWORD, LPCSTR);
__declspec(dllimport) void* __stdcall MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, ULONG_PTR);
__declspec(dllimport) BOOL __stdcall SetHandleInformation(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL __stdcall GetHandleInformation(HANDLE, DWORD*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);

typedef DWORD (*QueryObject)(HANDLE, DWORD, void*, DWORD, DWORD*);
enum { SAME = 2, MOVE = 3, PROTECT = 2, SYNCHRONIZE_ONLY = 0x100000 };
static const char name[] = "ntemu-ob-remote";
static const char orphan[] = "ntemu-ob-staged";

// One writer per stage. Publish the handle before advancing to the next stage.
static volatile struct {
    DWORD stage;
    HANDLE source, target;
} *shared;

enum { START, READY, LOCK, LOCKED, UNLOCK, UNLOCKED, MOVED, REUSED, IMPORT, IMPORTED };

static void await_stage(DWORD stage) {
    for (int i = 0; i < 3000; ++i) {
        if (shared->stage >= stage) return;
        Sleep(1);
    }
    test_fail("ob_remote: stage timeout\n", 50 + stage);
}

static void count(HANDLE h, DWORD expected, DWORD code) {
    QueryObject query = (QueryObject)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    struct { DWORD attributes, access, handles, pointers, reserved[10]; } basic;
    DWORD len;
    if (!query || query(h, 0, &basic, sizeof(basic), &len) || basic.handles != expected)
        test_fail("ob_remote: handle count\n", code);
}

static void source(void) {
    HANDLE h = OpenEventA(EVENT_ALL_ACCESS, 0, name);
    if (!h || WaitForSingleObject(h, 0) != WAIT_TIMEOUT) test_fail("ob_remote: source\n", 1);
    shared->source = h;
    shared->stage = READY;
    await_stage(LOCK);
    DWORD flags;
    if (!SetHandleInformation(h, PROTECT, PROTECT) || !GetHandleInformation(h, &flags) || !(flags & PROTECT))
        test_fail("ob_remote: protect\n", 2);
    shared->stage = LOCKED;
    await_stage(UNLOCK);
    if (!SetEvent(h) || !SetHandleInformation(h, PROTECT, 0) || !GetHandleInformation(h, &flags) || (flags & PROTECT))
        test_fail("ob_remote: unprotect\n", 3);
    shared->stage = UNLOCKED;
    await_stage(MOVED);
    if (SetEvent(h) || GetLastError() != 6) test_fail("ob_remote: stale source\n", 4);
    HANDLE replacement = CreateEventA(0, 1, 0, 0);
    if (replacement != h || !SetEvent(replacement) || !CloseHandle(replacement))
        test_fail("ob_remote: slot reuse\n", 5);
    shared->stage = REUSED;
    ExitProcess(0);
}

static void target(void) {
    await_stage(IMPORT);
    HANDLE h = shared->target;
    if (WaitForSingleObject(h, 0) != WAIT_TIMEOUT || !SetEvent(h)) test_fail("ob_remote: target\n", 6);
    count(h, 2, 7);
    shared->stage = IMPORTED;
    Sleep(5000); // Parent must terminate us with both imported and staged handles live.
    test_fail("ob_remote: not terminated\n", 8);
}

static HANDLE spawn(HANDLE section, WORD role) {
    WORD env[18];
    ULONG_PTR value = (ULONG_PTR)section;
    env[0] = role;
    env[17] = 0;
    for (int i = 16; i; --i, value /= 10) env[i] = '0' + value % 10;
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "ob_remote.exe");
    test_copy(cmd, path);
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!SetEnvironmentVariableW(L"NTEMU_OB_REMOTE", env) || !CreateProcessA(path, cmd, 0, 0, 1, 0, 0, 0, &si, &pi))
        test_fail("ob_remote: spawn\n", 9);
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static void exited(HANDLE process, DWORD expected) {
    DWORD code;
    if (WaitForSingleObject(process, 3000) || !GetExitCodeProcess(process, &code) || code != expected)
        test_fail("ob_remote: child exit\n", 10);
}

static HANDLE restricted(HANDLE process) {
    HANDLE self = GetCurrentProcess(), limited;
    if (!DuplicateHandle(self, process, self, &limited, SYNCHRONIZE_ONLY, 0, 0))
        test_fail("ob_remote: restrict process\n", 11);
    return limited;
}

void mainCRTStartup(void) {
    WORD env[18];
    if (GetEnvironmentVariableW(L"NTEMU_OB_REMOTE", env, 18) == 17) {
        ULONG_PTR value = 0;
        for (int i = 1; i <= 16; ++i) value = value * 10 + env[i] - '0';
        shared = MapViewOfFile((HANDLE)value, 2, 0, 0, 4096);
        if (!shared) test_fail("ob_remote: child map\n", 12);
        if (env[0] == 'A') source();
        target();
    }

    HANDLE self = GetCurrentProcess(), section;
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, 4, 0, 4096, 0);
    shared = MapViewOfFile(map, 2, 0, 0, 4096);
    if (!shared || !DuplicateHandle(self, map, self, &section, 0, 1, SAME)) test_fail("ob_remote: map\n", 13);
    shared->stage = START;
    HANDLE event = CreateEventA(0, 1, 0, name);
    if (!event) test_fail("ob_remote: create\n", 14);
    HANDLE a = spawn(section, 'A'), b = spawn(section, 'B');
    CloseHandle(section);
    CloseHandle(map);
    await_stage(READY);
    HANDLE src = shared->source, dst, copy;
    count(event, 2, 15);
    HANDLE ra = restricted(a), rb = restricted(b);
    if (DuplicateHandle(ra, src, b, &dst, 0, 0, SAME) || GetLastError() != 5 ||
        DuplicateHandle(a, src, rb, &dst, 0, 0, SAME) || GetLastError() != 5)
        test_fail("ob_remote: process access\n", 16);
    CloseHandle(ra);
    CloseHandle(rb);
    count(event, 2, 17);

    // B hasn't touched its handle. Move it back out before allowing any import.
    if (!DuplicateHandle(a, src, b, &dst, 0, 0, SAME)) test_fail("ob_remote: third party\n", 18);
    count(event, 2, 19); // Staged copy pins the object but is not yet imported.
    if (!DuplicateHandle(b, dst, self, &copy, 0, 0, MOVE) || !SetEvent(copy) || WaitForSingleObject(event, 0) ||
        !ResetEvent(event) || !CloseHandle(copy)) test_fail("ob_remote: staged move\n", 20);
    count(event, 2, 21);
    shared->stage = LOCK;
    await_stage(LOCKED);
    if (DuplicateHandle(a, src, b, &dst, 0, 0, MOVE)) test_fail("ob_remote: protected move\n", 22);
    count(event, 2, 23);
    shared->stage = UNLOCK;
    await_stage(UNLOCKED);
    if (WaitForSingleObject(event, 0) || !ResetEvent(event) || !DuplicateHandle(a, src, b, &dst, 0, 0, MOVE))
        test_fail("ob_remote: materialized move\n", 24);
    shared->target = dst;
    shared->stage = MOVED;
    await_stage(REUSED);
    exited(a, 0);
    if (WaitForSingleObject(event, 0) != WAIT_TIMEOUT) test_fail("ob_remote: aliased slot\n", 25);
    shared->stage = IMPORT;
    await_stage(IMPORTED);
    if (WaitForSingleObject(event, 0)) test_fail("ob_remote: target signal\n", 26);
    HANDLE pending = CreateEventA(0, 1, 1, orphan);
    if (!pending || !DuplicateHandle(self, pending, b, &dst, 0, 0, SAME) || !CloseHandle(pending))
        test_fail("ob_remote: stage orphan\n", 27);
    pending = OpenEventA(EVENT_ALL_ACCESS, 0, orphan);
    if (!pending || WaitForSingleObject(pending, 0) || !CloseHandle(pending)) test_fail("ob_remote: lifetime\n", 28);
    if (!TerminateProcess(b, 42)) test_fail("ob_remote: terminate\n", 29);
    exited(b, 42);
    // Retain the process handle: rundown must not depend on closing it.
    count(event, 1, 30);
    if (OpenEventA(EVENT_ALL_ACCESS, 0, orphan) || GetLastError() != 2 || !CloseHandle(event) ||
        OpenEventA(EVENT_ALL_ACCESS, 0, name) || GetLastError() != 2) test_fail("ob_remote: name leaked\n", 31);
    CloseHandle(a);
    CloseHandle(b);
    test_out("ob_remote ok\n");
    ExitProcess(0);
}
