#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("console: " #x "\n", __LINE__); } while (0)
#define HIDDEN 0x08000000u
#define NEW_CONSOLE 0x10u
#define DETACHED 8u
__declspec(dllimport) DWORD GetConsoleOutputCP(void);
__declspec(dllimport) DWORD GetConsoleOriginalTitleW(WORD*, DWORD);
__declspec(dllimport) BOOL SetConsoleOutputCP(DWORD);
__declspec(dllimport) BOOL GetConsoleMode(HANDLE, DWORD*);
__declspec(dllimport) DWORD GetCurrentProcessId(void);
__declspec(dllimport) DWORD GetConsoleProcessList(DWORD*, DWORD);
__declspec(dllimport) BOOL FreeConsole(void);
__declspec(dllimport) BOOL AllocConsole(void);
__declspec(dllimport) BOOL AttachConsole(DWORD);
__declspec(dllimport) HANDLE CreateConsoleScreenBuffer(DWORD, DWORD, void*, DWORD, void*);
__declspec(dllimport) BOOL WriteConsoleOutputCharacterW(HANDLE, const WORD*, DWORD, DWORD, DWORD*);
__declspec(dllimport) BOOL ReadConsoleOutputCharacterW(HANDLE, WORD*, DWORD, DWORD, DWORD*);

static void members(DWORD count) {
    DWORD ids[3] = {0, 0, 0x76543210};
    if (count == 2) {
        CHECK(GetConsoleProcessList(ids, 1) == 2);
        CHECK(!ids[1]);
    }
    CHECK(GetConsoleProcessList(ids, 2) == count);
    CHECK(ids[2] == 0x76543210);
    if (count == 1) CHECK(ids[0] == GetCurrentProcessId());
    if (count == 2) {
        CHECK(ids[0] && ids[1] && ids[0] != ids[1]);
        CHECK(ids[0] == GetCurrentProcessId() || ids[1] == GetCurrentProcessId());
    }
}

static HANDLE start_image(const char* image, const WORD* role, DWORD flags, HANDLE output) {
    char path[600], cmd[600];
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    test_sibling(path, sizeof(path), image);
    test_copy(cmd, path);
    CHECK(SetEnvironmentVariableW(L"CONSOLE_ROLE", role));
    if (role[0] == 'n') si.lpTitle = "Separate console";
    if (output) {
        si.dwFlags = 0x100; // STARTF_USESTDHANDLES, deliberately leave stdin NULL
        si.hStdOutput = si.hStdError = output;
    }
    CHECK(CreateProcessA(path, cmd, 0, 0, output != 0, flags, 0, 0, &si, &pi));
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static HANDLE start(const WORD* role, DWORD flags) {
    return start_image("console.exe", role, flags, 0);
}

static void finish(HANDLE process) {
    DWORD code;
    CHECK(WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(process, &code));
    CloseHandle(process);
    if (code) test_fail("console child failed\n", code);
}

static void redirected(const char* image, DWORD flags, const WORD* role) {
    struct { DWORD size; void* sd; BOOL inherit; } sa = {sizeof(sa), 0, 1};
    HANDLE rd, wr;
    CHECK(CreatePipe(&rd, &wr, &sa, 0));
    HANDLE child = start_image(image, role, flags, wr);
    CloseHandle(wr);
    finish(child);
    char bytes[2];
    DWORD n;
    CHECK(ReadFile(rd, bytes, 2, &n, 0) && n == 2 && bytes[0] == 'o' && bytes[1] == 'e');
    CloseHandle(rd);
}

// Supervisor owns the events, but never attaches to the intermediate parent's console.
static HANDLE gate(char id, BOOL create) {
    char name[] = "console-X-00000000";
    WORD tag[9];
    CHECK(GetEnvironmentVariableW(L"CONSOLE_TAG", tag, 9) == 8);
    name[8] = id;
    for (int i = 0; i < 8; ++i) name[10 + i] = (char)tag[i];
    HANDLE h = create ? CreateEventA(0, 1, 0, name) : OpenEventA(EVENT_ALL_ACCESS, 0, name);
    CHECK(h);
    return h;
}

void mainCRTStartup(void) {
    WORD role[2];
    DWORD mode, n;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetEnvironmentVariableW(L"CONSOLE_ROLE", role, 2) == 1) {
        switch (role[0]) {
        case 'w':
            CHECK(!GetConsoleOutputCP());
            members(0);
            break;
        case 'i':
            CHECK(GetConsoleOutputCP() == 65001);
            members(2);
            CHECK(SetConsoleOutputCP(936));
            break;
        case 'n': {
            // The original title identifies the console's saved settings, not the executable alone.
            WORD title[64];
            const WORD expected[] = L"Separate console";
            CHECK(GetConsoleOriginalTitleW(title, 64) == sizeof(expected) / sizeof(WORD) - 1);
            for (unsigned i = 0; i < sizeof(expected) / sizeof(WORD); ++i) CHECK(title[i] == expected[i]);
            CHECK(GetConsoleOutputCP() == 936);
            members(1);
            CHECK(GetConsoleMode(out, &mode));
            CHECK(GetConsoleMode(GetStdHandle((DWORD)-10), &mode));
            break;
        }
        case 'd':
            CHECK(!GetConsoleOutputCP());
            members(0);
            CHECK(!out && !GetStdHandle((DWORD)-10) && !GetStdHandle((DWORD)-12));
            CHECK(!AttachConsole(GetCurrentProcessId()));
            CHECK(AttachConsole(~0u));
            CHECK(GetConsoleOutputCP() == 65001);
            members(2);
            DWORD ids[2];
            CHECK(GetConsoleProcessList(ids, 2) == 2);
            DWORD parent = ids[0] == GetCurrentProcessId() ? ids[1] : ids[0];
            CHECK(!AllocConsole() && !AttachConsole(parent));
            CHECK(FreeConsole() && !GetConsoleOutputCP());
            CHECK(AllocConsole());
            members(1);
            CHECK(GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode));
            CHECK(SetConsoleOutputCP(936));
            CHECK(FreeConsole() && FreeConsole());
            CHECK(AttachConsole(parent));
            CHECK(GetConsoleOutputCP() == 65001);
            members(2);
            CHECK(FreeConsole());
            break;
        case 'r':
        case 's':
            CHECK(GetConsoleOutputCP() == (role[0] == 'r' ? 936 : 0));
            members(role[0] == 'r' ? 1 : 0);
            CHECK(!GetStdHandle((DWORD)-10));
            CHECK(WriteFile(out, "o", 1, &n, 0) && n == 1);
            CHECK(WriteFile(GetStdHandle((DWORD)-12), "e", 1, &n, 0) && n == 1);
            break;
        case 'p': {
            CHECK(SetConsoleOutputCP(65001));
            struct { DWORD size; void* sd; BOOL inherit; } sa = {sizeof(sa), 0, 1};
            HANDLE buffer = CreateConsoleScreenBuffer(0xc0000000u, 3, &sa, 1, 0);
            CHECK(buffer != INVALID_HANDLE_VALUE);
            CHECK(WriteConsoleOutputCharacterW(buffer, L"X", 1, 0, &n) && n == 1);
            CloseHandle(start_image("console.exe", L"g", 0, buffer));
            CloseHandle(buffer);
            CHECK(WaitForSingleObject(gate('R', 0), 3000) == WAIT_OBJECT_0);
            break;
        }
        case 'g': {
            CHECK(GetConsoleOutputCP() == 65001);
            members(2);
            CHECK(SetEvent(gate('R', 0)));
            CHECK(WaitForSingleObject(gate('G', 0), 5000) == WAIT_OBJECT_0);
            CHECK(GetConsoleOutputCP() == 65001);
            members(1);
            CHECK(SetConsoleOutputCP(936) && GetConsoleOutputCP() == 936);
            // The non-active buffer must survive both local alias and parent close.
            WORD cell, tag[9];
            HANDLE alias;
            CHECK(DuplicateHandle(GetCurrentProcess(), out, GetCurrentProcess(), &alias, 0, 0, 2));
            CloseHandle(out);
            CHECK(ReadConsoleOutputCharacterW(alias, &cell, 1, 0, &n) && n == 1 && cell == 'X');
            CloseHandle(alias);
            CHECK(GetEnvironmentVariableW(L"CONSOLE_TAG", tag, 9) == 8);
            DWORD supervisor = 0;
            for (int i = 7; i >= 0; --i)
                supervisor = supervisor * 16 + (tag[i] <= '9' ? tag[i] - '0' : tag[i] - 'a' + 10);
            CHECK(FreeConsole() && AttachConsole(supervisor));
            members(2);
            CHECK(FreeConsole());
            CHECK(SetEvent(gate('D', 0)));
            break;
        }
        default: ExitProcess(99);
        }
        ExitProcess(0);
    }
#ifdef GUI_SUBSYSTEM
    // A host terminal must not attach to a GUI image or its new instance.
    CHECK(!GetConsoleOutputCP() && !out && !GetStdHandle((DWORD)-10));
    members(0);
    finish(start_image("console_gui.exe", L"w", 0, 0));
    ExitProcess(0);
#endif
    CHECK(SetConsoleOutputCP(65001));
    members(1);
    finish(start(L"i", 0));
    members(1);
    CHECK(GetConsoleOutputCP() == 936);
    CHECK(SetConsoleOutputCP(65001));
    finish(start(L"n", HIDDEN));
    finish(start(L"n", NEW_CONSOLE));
    finish(start(L"d", DETACHED));
    // GUI images start unattached, but may still AttachConsole or AllocConsole.
    finish(start_image("console_gui.exe", L"d", 0, 0));
    finish(start_image("console_gui.exe", L"d", NEW_CONSOLE, 0));
    finish(start_image("console_gui.exe", L"d", HIDDEN, 0));
    members(1);
    redirected("console.exe", HIDDEN, L"r");
    redirected("console.exe", DETACHED, L"s");
    redirected("console_gui.exe", NEW_CONSOLE, L"s");
    CHECK(GetConsoleOutputCP() == 65001);
    CHECK(SetConsoleOutputCP(936));

    DWORD pid = GetCurrentProcessId();
    WORD tag[9] = {0};
    for (int i = 0; i < 8; ++i) tag[i] = L"0123456789abcdef"[(pid >> (4 * i)) & 15];
    CHECK(SetEnvironmentVariableW(L"CONSOLE_TAG", tag));
    HANDLE ready = gate('R', 1), go = gate('G', 1), done = gate('D', 1);
    finish(start(L"p", HIDDEN));
    CHECK(SetEvent(go));
    CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0);
    CloseHandle(ready);
    CloseHandle(go);
    CloseHandle(done);
    test_out("console ok\n");
    ExitProcess(0);
}
