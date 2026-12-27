#include "win.h"

typedef void (__stdcall *TimerCallback)(void*, DWORD, DWORD);
__declspec(dllimport) HANDLE __stdcall CreateWaitableTimerA(void*, BOOL, LPCSTR);
__declspec(dllimport) HANDLE __stdcall OpenWaitableTimerA(DWORD, BOOL, LPCSTR);
__declspec(dllimport) BOOL __stdcall SetWaitableTimer(HANDLE, long long*, long, TimerCallback, void*, BOOL);
__declspec(dllimport) BOOL __stdcall SetWaitableTimerEx(HANDLE, long long*, long, TimerCallback, void*, void*, DWORD);
__declspec(dllimport) BOOL __stdcall CancelWaitableTimer(HANDLE);
__declspec(dllimport) DWORD __stdcall SleepEx(DWORD, BOOL);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);

static DWORD owner;
static volatile DWORD calls;
static void __stdcall fired(void* ctx, DWORD low, DWORD high) {
    if (ctx != &owner || GetCurrentThreadId() != owner || !(low | high)) test_fail("timer APC args\n", 11);
    ++calls;
}

void mainCRTStartup(void) {
    owner = GetCurrentThreadId();
    char name[] = "ntemu-timer-00000000";
    for (int i = 0; i < 8; ++i) name[12+i] = "0123456789abcdef"[(owner >> (4*i)) & 15];
    HANDLE timer = CreateWaitableTimerA(0, 1, name);
    HANDLE alias = OpenWaitableTimerA(0x1f0003, 0, name);
    if (!timer || !alias) test_fail("named timer\n", 1);
    long long later = -100000000, soon = -100000, now = 0;
    struct { long long remaining; BYTE state, padding[7]; } info;
    DWORD len;
    DWORD (__stdcall *query)(HANDLE, DWORD, void*, DWORD, DWORD*) = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryTimer");
    if (!query || !SetWaitableTimer(timer, &later, 0, 0, 0, 0) || query(alias, 0, &info, 16, &len) ||
        info.state || info.remaining <= 0 || len != 16) test_fail("timer query\n", 2);
    if (!SetWaitableTimerEx(alias, &soon, 0, 0, 0, 0, 0) || WaitForSingleObject(timer, 2000) ||
        !CancelWaitableTimer(alias) || WaitForSingleObject(alias, 0) || query(timer, 0, &info, 16, 0) ||
        !info.state) test_fail("manual timer\n", 3);
    if (!SetWaitableTimer(timer, &later, 0, 0, 0, 0) || WaitForSingleObject(alias, 0) != WAIT_TIMEOUT)
        test_fail("timer reset\n", 4);
    CloseHandle(alias);
    CloseHandle(timer);
    timer = CreateWaitableTimerA(0, 0, 0);
    if (!timer || !SetWaitableTimer(timer, &now, 0, fired, &owner, 0) || WaitForSingleObject(timer, 2000) ||
        WaitForSingleObject(timer, 0) != WAIT_TIMEOUT || calls || !CancelWaitableTimer(timer) || SleepEx(1, 1) || calls)
        test_fail("cancel queued APC\n", 5);
    if (!SetWaitableTimer(timer, &soon, 0, fired, &owner, 0) || SleepEx(2000, 1) != 0xc0 || calls != 1 ||
        WaitForSingleObject(timer, 0)) test_fail("timer APC\n", 6);
    if (!SetWaitableTimer(timer, &soon, 10, 0, 0, 0) || WaitForSingleObject(timer, 2000) ||
        WaitForSingleObject(timer, 2000) || !CancelWaitableTimer(timer)) test_fail("periodic timer\n", 7);
    CloseHandle(timer);
    test_out("timer ok\n");
    ExitProcess(0);
}
