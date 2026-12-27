#include "win.h"
__declspec(dllimport) HANDLE CreateJobObjectA(void*, LPCSTR);
__declspec(dllimport) BOOL AssignProcessToJobObject(HANDLE, HANDLE);
__declspec(dllimport) BOOL IsProcessInJob(HANDLE, HANDLE, BOOL*);
__declspec(dllimport) BOOL SetInformationJobObject(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) BOOL QueryInformationJobObject(HANDLE, DWORD, void*, DWORD, DWORD*);
__declspec(dllimport) BOOL TerminateJobObject(HANDLE, DWORD);
__declspec(dllimport) HANDLE CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);

static struct PROCESS_INFORMATION spawn(void) {
    char cmd[600];
    test_sibling(cmd, sizeof(cmd), "job.exe");
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(0, cmd, 0, 0, 0, CREATE_SUSPENDED, 0, 0, &si, &pi)) test_fail("spawn\n", 1);
    return pi;
}

static DWORD packet(HANDLE port, DWORD expected) {
    DWORD msg;
    ULONG_PTR key;
    void* pid;
    if (!GetQueuedCompletionStatus(port, &msg, &key, &pid, 5000) || msg != expected || key != 77)
        test_fail("job packet\n", 2);
    return (DWORD)(ULONG_PTR)pid;
}

void mainCRTStartup(void) {
    WORD env[4];
    if (GetEnvironmentVariableW(L"NTEMU_JOB", env, 4)) {
        BOOL member;
        if (!IsProcessInJob(GetCurrentProcess(), 0, &member) || !member) test_fail("member\n", 3);
        struct PROCESS_INFORMATION leaf = spawn();
        CloseHandle(leaf.hProcess);
        CloseHandle(leaf.hThread);
        ExitProcess(0);
    }
    SetEnvironmentVariableW(L"NTEMU_JOB", L"1");
    HANDLE outer = CreateJobObjectA(0, 0), inner = CreateJobObjectA(0, 0);
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    ULONG_PTR binding[2] = {77, (ULONG_PTR)port};
    DWORD limits[36];
    test_zero(limits, sizeof(limits));
    limits[4] = 0x2008;
    limits[10] = 2;
    if (!outer || !inner || !SetInformationJobObject(outer, 7, binding, 16) ||
        !SetInformationJobObject(inner, 9, limits, sizeof(limits))) test_fail("configure\n", 4);
    struct PROCESS_INFORMATION mid = spawn();
    if (!AssignProcessToJobObject(outer, mid.hProcess) || !AssignProcessToJobObject(inner, mid.hProcess) ||
        packet(port, 6) != mid.dwProcessId || ResumeThread(mid.hThread) != 1) test_fail("assign\n", 5);
    DWORD leaf = packet(port, 6);
    if (!leaf || packet(port, 7) != mid.dwProcessId) test_fail("middle exit\n", 6);
    ULONG_PTR list[4];
    if (!QueryInformationJobObject(inner, 3, list, sizeof(list), 0) || list[1] != leaf) test_fail("descendant\n", 7);
    BOOL member;
    if (!IsProcessInJob(mid.hProcess, outer, &member) || member) test_fail("exited member\n", 9);
    HANDLE alias;
    HANDLE self = GetCurrentProcess();
    if (!DuplicateHandle(self, inner, self, &alias, 0, 0, 2) || !CloseHandle(alias) ||
        !QueryInformationJobObject(inner, 3, list, sizeof(list), 0) || list[1] != leaf)
        test_fail("nonfinal close\n", 10);
    if (!CloseHandle(inner) || packet(port, 7) != leaf || packet(port, 4)) test_fail("kill close\n", 8);
    CloseHandle(mid.hProcess);
    CloseHandle(mid.hThread);
    struct PROCESS_INFORMATION target = spawn();
    if (!AssignProcessToJobObject(outer, target.hProcess) || packet(port, 6) != target.dwProcessId ||
        !IsProcessInJob(target.hProcess, outer, &member) || !member || !TerminateJobObject(outer, 92) ||
        WaitForSingleObject(target.hProcess, 5000)) test_fail("terminate\n", 11);
    DWORD code;
    if (!GetExitCodeProcess(target.hProcess, &code) || code != 92) test_fail("exit code\n", 12);
    CloseHandle(target.hThread);
    CloseHandle(target.hProcess);
    CloseHandle(outer);
    CloseHandle(port);
    test_out("job ok\n");
    ExitProcess(0);
}
