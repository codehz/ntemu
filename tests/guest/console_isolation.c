#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("console isolation: " #x "\n", __LINE__); } while (0)
#define CREATE_NEW_CONSOLE 0x10

typedef struct { short x, y; } Coord;
__declspec(dllimport) DWORD GetCurrentProcessId(void);
__declspec(dllimport) BOOL ReadConsoleOutputCharacterW(HANDLE, WORD*, DWORD, Coord, DWORD*);
__declspec(dllimport) BOOL WriteConsoleOutputCharacterW(HANDLE, const WORD*, DWORD, Coord, DWORD*);

static HANDLE gate(char id, const WORD* tag, BOOL child) {
    char name[] = "console-isolation-X-00000000";
    name[18] = id;
    for (int i = 0; i < 8; ++i) name[20 + i] = (char)tag[i];
    HANDLE h = child ? OpenEventA(EVENT_ALL_ACCESS, 0, name) : CreateEventA(0, 0, 0, name);
    CHECK(h);
    return h;
}

static HANDLE current_buffer(void) {
    HANDLE h = CreateFileA("CONOUT$", 0xc0000000, 3, 0, 3, 0, 0);
    CHECK(h != INVALID_HANDLE_VALUE);
    return h;
}

static void put(HANDLE out, WORD ch) {
    DWORD n;
    CHECK(WriteConsoleOutputCharacterW(out, &ch, 1, (Coord){0, 0}, &n) && n == 1);
}

static WORD cell(HANDLE out) {
    WORD ch;
    DWORD n;
    CHECK(ReadConsoleOutputCharacterW(out, &ch, 1, (Coord){0, 0}, &n) && n == 1);
    return ch;
}

void mainCRTStartup(void) {
    WORD tag[9] = {0};
    DWORD length = GetEnvironmentVariableW(L"CONSOLE_ISOLATION_TAG", tag, 9);
    CHECK(!length || length == 8);
    if (!length) {
        DWORD pid = GetCurrentProcessId();
        for (int i = 0; i < 8; ++i) tag[i] = L"0123456789abcdef"[(pid >> (4 * i)) & 15];
        CHECK(SetEnvironmentVariableW(L"CONSOLE_ISOLATION_TAG", tag));
    }
    HANDLE ready = gate('R', tag, length != 0);
    HANDLE advance = gate('A', tag, length != 0);
    HANDLE out = current_buffer();
    if (length) {
        put(out, 'C');
        CHECK(cell(out) == 'C');
        CHECK(SetEvent(ready));
        CHECK(WaitForSingleObject(advance, 5000) == WAIT_OBJECT_0);
        CHECK(cell(out) == 'C');
        put(out, 'D');
        CHECK(cell(out) == 'D');
        CHECK(SetEvent(ready));
        // Keep the console open until the parent kills us, even on a slow host.
        WaitForSingleObject(advance, 10000);
        ExitProcess(1);
    }

    put(out, 'P');
    char path[600], cmd[600];
    test_sibling(path, sizeof(path), "console_isolation.exe");
    test_copy(cmd, path);
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(path, cmd, 0, 0, 0, CREATE_NEW_CONSOLE, 0, 0, &si, &pi));
    CloseHandle(pi.hThread);

    // Each auto-reset ready signal follows a write to the same cell in the other console.
    HANDLE waits[] = {pi.hProcess, ready};
    CHECK(WaitForMultipleObjects(2, waits, 0, 5000) == WAIT_OBJECT_0 + 1);
    CHECK(cell(out) == 'P');
    put(out, 'Q');
    CHECK(SetEvent(advance));
    CHECK(WaitForMultipleObjects(2, waits, 0, 5000) == WAIT_OBJECT_0 + 1);
    CHECK(cell(out) == 'Q');
    CHECK(TerminateProcess(pi.hProcess, 42));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 42);
    CloseHandle(pi.hProcess);

    CHECK(cell(out) == 'Q');
    put(out, 'S');
    HANDLE reopened = current_buffer();
    CHECK(cell(reopened) == 'S');
    put(reopened, 'T');
    CHECK(cell(out) == 'T');
    CloseHandle(reopened);
    CloseHandle(out);
    CloseHandle(advance);
    CloseHandle(ready);
    test_out("console isolation ok\n");
    ExitProcess(0);
}
