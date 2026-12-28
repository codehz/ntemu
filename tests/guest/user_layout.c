#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user layout: " #x "\n", __LINE__); } while (0)
#define US ((HANDLE)0x04090409)
#define KLF_ACTIVATE 1u

__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) void SetLastError(DWORD);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) HANDLE GetKeyboardLayout(DWORD);
__declspec(dllimport) int GetKeyboardLayoutList(int, HANDLE*);
__declspec(dllimport) BOOL GetKeyboardLayoutNameW(unsigned short*);
__declspec(dllimport) HANDLE ActivateKeyboardLayout(HANDLE, DWORD);
__declspec(dllimport) HANDLE LoadKeyboardLayoutW(const unsigned short*, DWORD);
__declspec(dllimport) char* GetCommandLineA(void);

static DWORD __stdcall worker(void* event) {
    return WaitForSingleObject(event, 5000);
}

void mainCRTStartup(void) {
    CHECK(GetKeyboardLayout(0) == US);
    CHECK(GetKeyboardLayout(GetCurrentThreadId()) == US);
    char *line = GetCommandLineA();
    if (*line == '#') {
        DWORD parent_tid = 0;
        while (*++line) parent_tid = parent_tid * 10 + (*line - '0');
        CHECK(parent_tid && GetKeyboardLayout(parent_tid) == US);
        ExitProcess(0);
    }
    char path[600], cmd[12] = {0};
    char* p = cmd + 11;
    DWORD current = GetCurrentThreadId();
    do { *--p = '0' + current % 10; } while ((current /= 10));
    *--p = '#';
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_zero(&si, sizeof(si));
    si.cb = sizeof(si);
    CHECK(GetModuleFileNameA(0, path, sizeof(path)));
    CHECK(CreateProcessA(path, p, 0, 0, 0, 0, 0, 0, &si, &pi));
    DWORD code;
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && !code);
    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess));
    DWORD tid;
    HANDLE event = CreateEventA(0, 0, 0, 0);
    CHECK(event);
    HANDLE thread = CreateThread(0, 0, worker, event, 0, &tid);
    CHECK(thread && tid && tid != GetCurrentThreadId());
    CHECK(GetKeyboardLayout(tid) == US);
    CHECK(SetEvent(event));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CHECK(CloseHandle(thread));
    CHECK(CloseHandle(event));
    SetLastError(0);
    CHECK(!GetKeyboardLayout(0xffffffffu) && GetLastError() == 1444);

    HANDLE list[8];
    for (int i = 0; i < 8; ++i) list[i] = (HANDLE)-1;
    CHECK(GetKeyboardLayoutList(0, 0) == 1);
    CHECK(GetKeyboardLayoutList(1, list) == 1 && list[0] == US);
    list[0] = 0;
    CHECK(GetKeyboardLayoutList(8, list) == 1 && list[0] == US);
    for (int i = 1; i < 8; ++i) CHECK(list[i] == (HANDLE)-1);
    CHECK(!GetKeyboardLayoutList(-1, list));
    CHECK(!GetKeyboardLayoutList(1, (HANDLE*)1));

    unsigned short name[10];
    for (int i = 0; i < 10; ++i) name[i] = 0xffff;
    CHECK(GetKeyboardLayoutNameW(name));
    for (int i = 0; i < 9; ++i) CHECK(name[i] == L"00000409"[i]);
    CHECK(name[9] == 0xffff);
    CHECK(ActivateKeyboardLayout(0, 0) == US);
    CHECK(ActivateKeyboardLayout((HANDLE)1, 0) == US);
    CHECK(ActivateKeyboardLayout(US, 0) == US);
    CHECK(!ActivateKeyboardLayout((HANDLE)0x04070407, 0));
    CHECK(GetKeyboardLayout(0) == US);
    CHECK(LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE) == US);
    CHECK(!LoadKeyboardLayoutW(L"ffffffff", 0));
    CHECK(GetKeyboardLayout(0) == US);
    test_out("user_layout ok\n");
    ExitProcess(0);
}
