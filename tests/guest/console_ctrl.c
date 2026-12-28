#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("ctrl: " #x "\n", __LINE__); } while (0)
__declspec(dllimport) DWORD GetCurrentProcessId(void);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) BOOL SetConsoleCtrlHandler(BOOL (*handler)(DWORD), BOOL add);
__declspec(dllimport) BOOL GenerateConsoleCtrlEvent(DWORD event, DWORD group);

static HANDLE received[2];
static DWORD main_tid;
static BOOL control(DWORD event) {
    if (event > 1 || GetCurrentThreadId() == main_tid) ExitProcess(99);
    return SetEvent(received[event]);
}

static HANDLE gate(char id, BOOL create) {
    char name[] = "ctrl-X-00000000";
    WORD tag[9];
    CHECK(GetEnvironmentVariableW(L"CTRL_TAG", tag, 9) == 8);
    name[5] = id;
    for (int i = 0; i < 8; ++i) name[7 + i] = (char)tag[i];
    HANDLE h = create ? CreateEventA(0, 1, 0, name) : OpenEventA(EVENT_ALL_ACCESS, 0, name);
    CHECK(h);
    return h;
}

void mainCRTStartup(void) {
    main_tid = GetCurrentThreadId();
    received[0] = CreateEventA(0, 1, 0, 0);
    received[1] = CreateEventA(0, 1, 0, 0);
    CHECK(received[0] && received[1] && SetConsoleCtrlHandler(control, 1));
    WORD tag[9] = {0};
    if (GetEnvironmentVariableW(L"CTRL_TAG", tag, 9)) {
        CHECK(SetEvent(gate('R', 0)));
        CHECK(WaitForSingleObject(received[1], 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(received[0], 0) == WAIT_TIMEOUT);
        CHECK(SetConsoleCtrlHandler(0, 0));
        CHECK(SetEvent(gate('A', 0)));
        CHECK(WaitForSingleObject(received[0], 5000) == WAIT_OBJECT_0);
        ExitProcess(0);
    }
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 8; ++i) tag[i] = L"0123456789abcdef"[(pid >> (4 * i)) & 15];
    CHECK(SetEnvironmentVariableW(L"CTRL_TAG", tag));
    HANDLE ready = gate('R', 1), enabled = gate('A', 1);
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "console_ctrl.exe");
    test_copy(cmd, path);
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(path, cmd, 0, 0, 0, 0x200, 0, 0, &si, &pi)); // CREATE_NEW_PROCESS_GROUP
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
    CHECK(!GenerateConsoleCtrlEvent(2, 0));
    CHECK(GenerateConsoleCtrlEvent(0, 0));
    CHECK(WaitForSingleObject(received[0], 3000) == WAIT_OBJECT_0);
    CHECK(GenerateConsoleCtrlEvent(1, pi.dwProcessId));
    CHECK(WaitForSingleObject(enabled, 3000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(received[1], 0) == WAIT_TIMEOUT);
    CHECK(GenerateConsoleCtrlEvent(0, 0));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && !code);
    CHECK(GenerateConsoleCtrlEvent(1, 0));
    CHECK(WaitForSingleObject(received[1], 3000) == WAIT_OBJECT_0);
    CHECK(SetConsoleCtrlHandler(control, 0));
    test_out("console ctrl ok\n");
    ExitProcess(0);
}
