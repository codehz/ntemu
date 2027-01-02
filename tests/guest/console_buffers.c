#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("buffers: " #x "\n", __LINE__); } while (0)
typedef struct { short x, y; } Coord;
typedef struct { short left, top, right, bottom; } Rect;
typedef struct { WORD ch, attr; } Cell;
typedef struct { Coord size, cursor; WORD attr; Rect window; Coord maximum; } Screen;
__declspec(dllimport) BOOL WriteConsoleOutputW(HANDLE, const Cell*, Coord, Coord, Rect*);
__declspec(dllimport) BOOL ReadConsoleOutputW(HANDLE, Cell*, Coord, Coord, Rect*);
__declspec(dllimport) BOOL SetConsoleCursorPosition(HANDLE, Coord);
__declspec(dllimport) BOOL GetConsoleScreenBufferInfo(HANDLE, Screen*);
__declspec(dllimport) BOOL SetConsoleScreenBufferSize(HANDLE, Coord);
typedef struct { WORD type, pad; BOOL down; WORD repeat, key, scan, ch; DWORD flags; } Record;
__declspec(dllimport) HANDLE CreateConsoleScreenBuffer(DWORD, DWORD, void*, DWORD, void*);
__declspec(dllimport) BOOL SetConsoleActiveScreenBuffer(HANDLE);
__declspec(dllimport) BOOL ReadConsoleOutputCharacterW(HANDLE, WORD*, DWORD, Coord, DWORD*);
__declspec(dllimport) BOOL WriteConsoleOutputCharacterW(HANDLE, const WORD*, DWORD, Coord, DWORD*);
__declspec(dllimport) BOOL FlushConsoleInputBuffer(HANDLE);
__declspec(dllimport) BOOL WriteConsoleInputW(HANDLE, const Record*, DWORD, DWORD*);
__declspec(dllimport) BOOL ReadConsoleInputW(HANDLE, Record*, DWORD, DWORD*);
__declspec(dllimport) BOOL PeekConsoleInputW(HANDLE, Record*, DWORD, DWORD*);
__declspec(dllimport) DWORD GetCurrentProcessId(void);
typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);

static HANDLE current(void) {
    HANDLE h = CreateFileA("CONOUT$", 0xc0000000, 3, 0, 3, 0, 0);
    CHECK(h != INVALID_HANDLE_VALUE);
    return h;
}
static WORD cell(HANDLE h) {
    WORD value;
    DWORD count;
    CHECK(ReadConsoleOutputCharacterW(h, &value, 1, (Coord){0,0}, &count) && count == 1);
    return value;
}
static void check_input(void) {
    HANDLE in = CreateFileA("CONIN$", 0xc0000000, 3, 0, 3, 0, 0);
    CHECK(in != INVALID_HANDLE_VALUE);
    CHECK(FlushConsoleInputBuffer(in));
    CHECK(WaitForSingleObject(in, 0) == WAIT_TIMEOUT);
    Record key = {1, 0, 1, 1, 'A', 30, 'a', 0}, result = {0};
    DWORD n;
    CHECK(WriteConsoleInputW(in, &key, 1, &n) && n == 1);
    CHECK(WaitForSingleObject(in, 500) == WAIT_OBJECT_0);
    CHECK(PeekConsoleInputW(in, &result, 1, &n) && n == 1 && result.ch == 'a');
    result.ch = 0;
    CHECK(ReadConsoleInputW(in, &result, 1, &n) && n == 1 && result.ch == 'a');
    CHECK(WaitForSingleObject(in, 0) == WAIT_TIMEOUT);
    CloseHandle(in);
}

void mainCRTStartup(void) {
    Query query = (Query)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    ULONG_PTR host = 0;
    CHECK(query && !query(GetCurrentProcess(), 0x31, &host, sizeof(host), 0));
    CHECK(host && host != GetCurrentProcessId());
    check_input();
    HANDLE original = current();
    DWORD n;
    CHECK(WriteConsoleOutputCharacterW(original, L"A", 1, (Coord){0,0}, &n) && n == 1);
    HANDLE other = CreateConsoleScreenBuffer(0xc0000000, 3, 0, 1, 0);
    CHECK(other != INVALID_HANDLE_VALUE);
    CHECK(WriteConsoleOutputCharacterW(other, L"B", 1, (Coord){0,0}, &n) && n == 1);
    CHECK(cell(original) == 'A' && cell(other) == 'B');
    CHECK(SetConsoleCursorPosition(original, (Coord){1, 2}));
    CHECK(SetConsoleCursorPosition(other, (Coord){3, 4}));
    Cell sent[] = {{'A', 0x1f}, {'Z', 0x2e}}, received[2];
    Rect region = {0, 0, 1, 0};
    CHECK(WriteConsoleOutputW(original, sent, (Coord){2, 1}, (Coord){0, 0}, &region));
    CHECK(SetConsoleActiveScreenBuffer(other));
    HANDLE active = current();
    CHECK(cell(active) == 'B');
    CHECK(SetConsoleActiveScreenBuffer(original));
    HANDLE restored = current();
    CHECK(cell(restored) == 'A' && cell(active) == 'B');
    Screen a, b;
    CHECK(GetConsoleScreenBufferInfo(restored, &a) && GetConsoleScreenBufferInfo(active, &b));
    CHECK(a.cursor.x == 1 && a.cursor.y == 2 && b.cursor.x == 3 && b.cursor.y == 4);
    CHECK(ReadConsoleOutputW(restored, received, (Coord){2, 1}, (Coord){0, 0}, &region));
    CHECK(received[0].ch == 'A' && received[0].attr == 0x1f);
    CHECK(received[1].ch == 'Z' && received[1].attr == 0x2e);
    HANDLE read_only;
    CHECK(DuplicateHandle(GetCurrentProcess(), original, GetCurrentProcess(), &read_only, 0x80000000, 0, 0));
    CHECK(!WriteFile(read_only, "X", 1, &n, 0));
    HANDLE upgraded;
    CHECK(!DuplicateHandle(GetCurrentProcess(), read_only, GetCurrentProcess(), &upgraded, 0x40000000, 0, 0));
    CHECK(cell(read_only) == 'A');
    CloseHandle(read_only);
    CloseHandle(other);
    CHECK(cell(active) == 'B');
    CloseHandle(active);
    CloseHandle(restored);
    // Exceed both the inline transport and one kernel RPC frame.
    CHECK(SetConsoleScreenBufferSize(original, (Coord){160, 400}));
    static WORD text[32768], copy[32768];
    for (DWORD i = 0; i < 32768; ++i) text[i] = 'A' + i % 26;
    CHECK(WriteConsoleOutputCharacterW(original, text, 32768, (Coord){0,0}, &n) && n == 32768);
    CHECK(ReadConsoleOutputCharacterW(original, copy, 32768, (Coord){0,0}, &n) && n == 32768);
    for (DWORD i = 0; i < n; ++i) CHECK(text[i] == copy[i]);
    CloseHandle(original);
    test_out("console buffers ok\n");
    ExitProcess(0);
}
