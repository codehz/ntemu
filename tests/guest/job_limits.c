#include "win.h"

__declspec(dllimport) HANDLE CreateJobObjectA(void*, LPCSTR);
__declspec(dllimport) HANDLE OpenJobObjectA(DWORD, BOOL, LPCSTR);
__declspec(dllimport) BOOL AssignProcessToJobObject(HANDLE, HANDLE);
__declspec(dllimport) BOOL IsProcessInJob(HANDLE, HANDLE, BOOL*);
__declspec(dllimport) BOOL SetInformationJobObject(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) BOOL QueryInformationJobObject(HANDLE, DWORD, void*, DWORD, DWORD*);
__declspec(dllimport) HANDLE CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) void* VirtualAlloc(void*, ULONG_PTR, DWORD, DWORD);
__declspec(dllimport) BOOL VirtualFree(void*, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL GlobalMemoryStatusEx(void*);

static const char name[] = "ntemu-job-limits";
static HANDLE job, port;
static void limits(DWORD flags, DWORD count) {
    DWORD info[36];
    test_zero(info, sizeof(info));
    info[4] = flags;
    info[10] = count;
    if (!SetInformationJobObject(job, 9, info, sizeof(info))) test_fail("limits\n", 1);
}

static void packet(DWORD expected, DWORD pid) {
    DWORD msg;
    ULONG_PTR key;
    void* ctx;
    if (!GetQueuedCompletionStatus(port, &msg, &key, &ctx, 5000) || msg != expected || key != 85 ||
        (ULONG_PTR)ctx != pid) test_fail("limit packet\n", 2);
}

static void memory_limits(DWORD pid) {
    struct {
        DWORD length, load;
        ULONG_PTR physical, available, commit_limit, commit_available, address_space, unused, extended;
    } memory = {sizeof(memory)};
    if (!GlobalMemoryStatusEx(&memory) || !memory.commit_available || memory.commit_available > memory.commit_limit)
        test_fail("commit availability\n", 22);
    DWORD info[36];
    test_zero(info, sizeof(info));
    info[4] = 0x300;
    info[28] = 0x400000;
    info[30] = 0x800000;
    if (!SetInformationJobObject(job, 9, info, sizeof(info))) test_fail("set quota\n", 17);
    void* p = VirtualAlloc(0, 0x1000000, 0x2000, 4);
    if (!p || !VirtualAlloc(p, 0x300000, 0x1000, 4) || !VirtualAlloc(p, 0x300000, 0x1000, 4) ||
        VirtualAlloc(0, 0x200000, 0x3000, 4)) test_fail("process quota\n", 18);
    packet(9, pid);
    if (!VirtualFree(p, 0x200000, 0x4000) || !VirtualAlloc(p, 0x200000, 0x1000, 4) ||
        !VirtualFree(p, 0, 0x8000)) test_fail("return quota\n", 19);
    info[28] = 0x1000000;
    if (!SetInformationJobObject(job, 9, info, sizeof(info)) || VirtualAlloc(0, 0x900000, 0x3000, 4))
        test_fail("job quota\n", 20);
    packet(10, pid);
    if (!QueryInformationJobObject(job, 9, info, sizeof(info), 0) || info[28] != 0x1000000 ||
        info[30] != 0x800000 || info[32] < 0x300000 || info[34] < info[32]) test_fail("query quota\n", 21);
    limits(8, 2);
}

static BOOL spawn(DWORD flags, struct PROCESS_INFORMATION* pi) {
    char cmd[600];
    test_sibling(cmd, sizeof(cmd), "job_limits.exe");
    struct STARTUPINFOA si;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    return CreateProcessA(0, cmd, 0, 0, 0, flags, 0, 0, &si, pi);
}

static void finish(struct PROCESS_INFORMATION* pi, DWORD expected) {
    DWORD code;
    if (WaitForSingleObject(pi->hProcess, 5000) || !GetExitCodeProcess(pi->hProcess, &code) || code != expected)
        test_fail("child exit\n", 3);
    CloseHandle(pi->hProcess);
    CloseHandle(pi->hThread);
}

static HANDLE start;
static DWORD __stdcall compete(void* arg) {
    if (WaitForSingleObject(start, 5000)) test_fail("barrier\n", 4);
    if (!spawn(CREATE_SUSPENDED, arg) && GetLastError() != 5) test_fail("limit error\n", 5);
    return 0;
}

void mainCRTStartup(void) {
    WORD env[4];
    BOOL member;
    if (GetEnvironmentVariableW(L"NTEMU_LIMIT_CHILD", env, 4)) {
        HANDLE query = OpenJobObjectA(4, 0, name);
        if (!query || !IsProcessInJob(GetCurrentProcess(), query, &member) || member) test_fail("named query\n", 6);
        DWORD info[12];
        if (!QueryInformationJobObject(query, 1, info, sizeof(info), 0) || info[10] != 1)
            test_fail("detached count\n", 7);
        CloseHandle(query);
        ExitProcess(0);
    }
    SetEnvironmentVariableW(L"NTEMU_LIMIT_CHILD", L"1");
    job = CreateJobObjectA(0, name);
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    ULONG_PTR binding[2] = {85, (ULONG_PTR)port};
    // libuv combines exception policy, breakaway and kill-on-close.
    DWORD extended[36];
    limits(0x3c00, 0);
    if (!QueryInformationJobObject(job, 9, extended, sizeof(extended), 0) || extended[4] != 0x3c00)
        test_fail("extended job flags\n", 16);
    limits(8, 2);
    if (!port || !SetInformationJobObject(job, 7, binding, 16) || !AssignProcessToJobObject(job, GetCurrentProcess()))
        test_fail("self assign\n", 8);
    __declspec(dllimport) DWORD GetCurrentProcessId(void);
    packet(6, GetCurrentProcessId());
    memory_limits(GetCurrentProcessId());
    struct PROCESS_INFORMATION children[2];
    test_zero(children, sizeof(children));
    start = CreateEventA(0, 1, 0, 0);
    HANDLE threads[2];
    for (int i = 0; i < 2; ++i) threads[i] = CreateThread(0, 0, compete, &children[i], 0, 0);
    if (!SetEvent(start) || WaitForMultipleObjects(2, threads, 1, 8000)) test_fail("concurrent spawn\n", 9);
    for (int i = 0; i < 2; ++i) CloseHandle(threads[i]);
    CloseHandle(start);
    if (!!children[0].hProcess == !!children[1].hProcess) test_fail("capacity\n", 10);
    struct PROCESS_INFORMATION* winner = &children[!children[0].hProcess];
    packet(6, winner->dwProcessId);
    packet(3, 0);
    if (!TerminateProcess(winner->hProcess, 71)) test_fail("kill\n", 11);
    finish(winner, 71);
    packet(7, winner->dwProcessId);
    struct PROCESS_INFORMATION pi;
    if (spawn(0x01000000, &pi) || GetLastError() != 5) test_fail("forbidden breakaway\n", 12);
    limits(8 | 0x800, 1);
    if (!spawn(0x01000000, &pi)) test_fail("breakaway\n", 13);
    finish(&pi, 0);
    limits(8 | 0x1000, 1);
    if (!spawn(0, &pi)) test_fail("silent\n", 14);
    finish(&pi, 0);
    DWORD info[12];
    if (!QueryInformationJobObject(job, 1, info, sizeof(info), 0) || info[9] != 2 || info[10] != 1)
        test_fail("accounting\n", 15);
    CloseHandle(job);
    CloseHandle(port);
    test_out("job limits ok\n");
    ExitProcess(0);
}
