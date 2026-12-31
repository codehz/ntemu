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

typedef struct { short x, y; } Coord;
typedef struct { short left, top, right, bottom; } Rect;
typedef struct {
    Coord size, cursor;
    WORD attr;
    Rect window;
    Coord maximum;
} ScreenInfo;

__declspec(dllimport) BOOL GetConsoleScreenBufferInfo(HANDLE, ScreenInfo*);
__declspec(dllimport) Coord GetLargestConsoleWindowSize(HANDLE);
__declspec(dllimport) BOOL SetConsoleWindowInfo(HANDLE, BOOL, const Rect*);
__declspec(dllimport) BOOL SetConsoleScreenBufferSize(HANDLE, Coord);
__declspec(dllimport) BOOL SetConsoleCursorPosition(HANDLE, Coord);
__declspec(dllimport) BOOL WriteConsoleOutputCharacterW(HANDLE, const WORD*, DWORD, Coord, DWORD*);

static HANDLE received;

static BOOL control(DWORD event) {
    return event == 0 && SetEvent(received);
}

static void marker(const char* text) {
    DWORD written, len = test_strlen(text);
    CHECK(WriteFile(GetStdHandle((DWORD)-12), text, len, &written, 0) && written == len);
}

static ScreenInfo window(HANDLE out, Rect expected) {
    ScreenInfo info;
    CHECK(GetConsoleScreenBufferInfo(out, &info));
    CHECK(info.window.left == expected.left && info.window.top == expected.top);
    CHECK(info.window.right == expected.right && info.window.bottom == expected.bottom);
    return info;
}

static void viewport(HANDLE input) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    ScreenInfo initial;
    CHECK(GetConsoleScreenBufferInfo(out, &initial));
    Coord largest = GetLargestConsoleWindowSize(out);
    Coord larger = {initial.size.x + 8, initial.size.y + 4};
    CHECK(SetConsoleScreenBufferSize(out, larger));
    ScreenInfo info = window(out, initial.window);
    CHECK(info.size.x == larger.x && info.size.y == larger.y);
    CHECK(info.maximum.x == largest.x && info.maximum.y == largest.y);

    Rect view = {3, 2, 6, 4};
    CHECK(SetConsoleWindowInfo(out, 1, &view));
    info = window(out, view);
    CHECK(!info.cursor.x && !info.cursor.y);
    DWORD n;
    CHECK(WriteConsoleOutputCharacterW(out, L"XVIEWY", 6, (Coord){2, 2}, &n) && n == 6);
    window(out, view); // Addressed output must not pan to the cursor.
    CHECK(SetConsoleCursorPosition(out, (Coord){4, 3}));
    window(out, view);
    CHECK(SetConsoleWindowInfo(out, 0, &(Rect){-1, 1, 2, 2}));
    Rect moved = {2, 3, 8, 6};
    window(out, moved);
    CHECK(!SetConsoleWindowInfo(input, 1, &view) && GetLastError() == 6);
    HANDLE read_only;
    CHECK(DuplicateHandle(GetCurrentProcess(), out, GetCurrentProcess(), &read_only, 1, 0, 0));
    window(read_only, moved);
    CHECK(!SetConsoleWindowInfo(read_only, 1, &view) && GetLastError() == 5);
    CloseHandle(read_only);
    CHECK(!SetConsoleWindowInfo(out, 1, &(Rect){0, 0, largest.x, 4}) && GetLastError() == 87);
    CHECK(!SetConsoleWindowInfo(out, 0, &(Rect){-3, 0, 0, 0}) && GetLastError() == 87);
    CHECK(!SetConsoleWindowInfo(out, 1, &(Rect){4, 2, 3, 4}) && GetLastError() == 87);
    CHECK(!SetConsoleWindowInfo(out, 1, &(Rect){1, 1, larger.x, 4}) && GetLastError() == 87);
    CHECK(!SetConsoleWindowInfo(out, 0, &(Rect){0, 0, 0, 32767}) && GetLastError() == 87);
    CHECK(!SetConsoleScreenBufferSize(out, (Coord){6, 4}) && GetLastError() == 87);
    info = window(out, moved);
    CHECK(info.size.x == larger.x && info.size.y == larger.y);

    CHECK(SetConsoleMode(out, 7)); // Processed output, wrap and VT processing.
    CHECK(WriteFile(out, "\x1b[2;3H", 6, &n, 0) && n == 6);
    info = window(out, moved);
    CHECK(info.cursor.x == 4 && info.cursor.y == 4);
    CHECK(SetConsoleMode(out, 3));
    CHECK(SetConsoleCursorPosition(out, (Coord){10, 8}));
    window(out, (Rect){4, 5, 10, 8});
    CHECK(WriteFile(out, "!", 1, &n, 0) && n == 1);
    window(out, (Rect){5, 5, 11, 8});
    CHECK(SetConsoleScreenBufferSize(out, (Coord){9, 6}));
    info = window(out, (Rect){2, 2, 8, 5});
    CHECK(info.cursor.x == 8 && info.cursor.y == 5);
    CHECK(info.maximum.x == 9 && info.maximum.y == 6);
    Coord limit = GetLargestConsoleWindowSize(out);
    CHECK(limit.x == largest.x && limit.y == largest.y);
    CHECK(SetConsoleCursorPosition(out, (Coord){0, 0}));
    window(out, (Rect){0, 0, 6, 3});
    CHECK(SetConsoleScreenBufferSize(out, initial.size));
    CHECK(SetConsoleWindowInfo(out, 1, &initial.window));
}

void mainCRTStartup(void) {
    HANDLE input = GetStdHandle((DWORD)-10);
    viewport(input);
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
