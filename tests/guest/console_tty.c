#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("tty: " #x "\n", __LINE__); } while (0)
#define ENABLE_PROCESSED_INPUT 1
#define ENABLE_LINE_INPUT 2
#define ENABLE_ECHO_INPUT 4
#define ERROR_OPERATION_ABORTED 995

__declspec(dllimport) BOOL SetConsoleCtrlHandler(BOOL (*handler)(DWORD), BOOL add);
__declspec(dllimport) BOOL SetConsoleMode(HANDLE, DWORD);
__declspec(dllimport) BOOL ReadConsoleW(HANDLE, void*, DWORD, DWORD*, void*);
__declspec(dllimport) void SetLastError(DWORD);
__declspec(dllimport) DWORD GetLastError(void);

static HANDLE received;

static BOOL control(DWORD event) {
    return event == 0 && SetEvent(received);
}

static void marker(const char* text) {
    DWORD written, len = test_strlen(text);
    CHECK(WriteFile(GetStdHandle((DWORD)-12), text, len, &written, 0) && written == len);
}

void mainCRTStartup(void) {
    HANDLE input = GetStdHandle((DWORD)-10);
    WORD buf[32];
    DWORD count;
    received = CreateEventA(0, 0, 0, 0); // Auto-reset for successive Ctrl+C events.
    CHECK(received && SetConsoleCtrlHandler(control, 1));
    CHECK(SetConsoleMode(input, ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT));
    marker("tty:idle\n");
    CHECK(WaitForSingleObject(received, 5000) == WAIT_OBJECT_0);

    marker("tty:line\n");
    count = 42;
    SetLastError(0);
    BOOL ok = ReadConsoleW(input, buf, 32, &count, 0);
    DWORD error = GetLastError();
    CHECK(ok == 1);
    CHECK(count == 0);
    CHECK(error == ERROR_OPERATION_ABORTED);
    CHECK(WaitForSingleObject(received, 5000) == WAIT_OBJECT_0);

    marker("tty:clean\n");
    CHECK(ReadConsoleW(input, buf, 32, &count, 0));
    CHECK(count == 4 && buf[0] == 'o' && buf[1] == 'k' && buf[2] == '\r' && buf[3] == '\n');

    CHECK(SetConsoleMode(input, 0));
    marker("tty:raw\n");
    CHECK(ReadConsoleW(input, buf, 1, &count, 0));
    CHECK(count == 1 && buf[0] == 3);
    CHECK(WaitForSingleObject(received, 200) == WAIT_TIMEOUT);
    marker("tty:done\n");
    ExitProcess(0);
}
