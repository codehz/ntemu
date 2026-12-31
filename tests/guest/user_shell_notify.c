// Exercise the image's Shell broker, not just ReadDirectoryChangesW. After
// the registration barrier, only filesystem operations can produce events.
#include "user_window.h"

typedef struct { void* pidl; BOOL recursive; } Entry;
typedef struct { HANDLE hwnd; DWORD msg; ULONG_PTR wp; LONG_PTR lp; DWORD time; int x, y; DWORD priv; } MSG;
__declspec(dllimport) DWORD OleInitialize(void*);
__declspec(dllimport) void OleUninitialize(void);
__declspec(dllimport) void* ILCreateFromPathW(const WORD*);
__declspec(dllimport) void ILFree(void*);
__declspec(dllimport) DWORD SHChangeNotifyRegister(HANDLE, int, DWORD, DWORD, int, const Entry*);
__declspec(dllimport) BOOL SHChangeNotifyDeregister(DWORD);
__declspec(dllimport) void SHChangeNotify(DWORD, DWORD, const void*, const void*);
__declspec(dllimport) HANDLE SHChangeNotification_Lock(HANDLE, DWORD, void***, DWORD*);
__declspec(dllimport) BOOL SHChangeNotification_Unlock(HANDLE);
__declspec(dllimport) BOOL SHGetPathFromIDListW(const void*, WORD*);
__declspec(dllimport) BOOL CreateDirectoryW(const WORD*, void*);
__declspec(dllimport) BOOL RemoveDirectoryW(const WORD*);
__declspec(dllimport) HANDLE CreateFileW(const WORD*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL MoveFileW(const WORD*, const WORD*);
__declspec(dllimport) BOOL DeleteFileW(const WORD*);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) DWORD MsgWaitForMultipleObjectsEx(DWORD, HANDLE*, DWORD, DWORD, DWORD);
__declspec(dllimport) DWORD GetTickCount(void);

enum { CHANGE = 0x8020, RENAME = 1, CREATE = 2, DELETE = 4, UPDATE = 0x2000 };
#define ROOT L"C:\\ntemu-shell-watch"
static const WORD dir[] = ROOT L"\\items";
static const WORD marker[] = ROOT L"\\marker.txt";
static const WORD first[] = ROOT L"\\items\\first.txt";
static const WORD second[] = ROOT L"\\items\\second.txt";
static DWORD seen;

static LONG_PTR __stdcall receive(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == WM_NCCREATE) return 1;
    if (msg != CHANGE) return 0;
    DWORD event;
    void** items;
    HANDLE lock = SHChangeNotification_Lock((HANDLE)wp, (DWORD)lp, &items, &event);
    CHECK(lock && items && items[0]);
    WORD path[260];
    CHECK(SHGetPathFromIDListW(items[0], path));
    event &= 0x7fffffff; // SHCNE_INTERRUPT marks events originating in the filesystem.
    if (event == 0x1000) CHECK(same_text(path, dir));
    if (event == UPDATE && same_text(path, marker)) seen |= UPDATE;
    if (event == CREATE && same_text(path, first)) seen |= CREATE;
    if (event == RENAME && same_text(path, first)) {
        CHECK(items[1] && SHGetPathFromIDListW(items[1], path) && same_text(path, second));
        seen |= RENAME;
    }
    if (event == DELETE && same_text(path, second)) seen |= DELETE;
    CHECK(SHChangeNotification_Unlock(lock));
    return 0;
}

static void await_event(DWORD event) {
    MSG msg;
    DWORD start = GetTickCount();
    while (!(seen & event)) {
        DWORD elapsed = GetTickCount() - start;
        CHECK(elapsed < 5000);
        DWORD wait = MsgWaitForMultipleObjectsEx(0, 0, 5000 - elapsed, 0x4ff, 4);
        if (wait == WAIT_TIMEOUT) {
            if (event == UPDATE) test_fail("Shell registration timed out\n", 1);
            if (event == CREATE) test_fail("Shell create timed out\n", 2);
            if (event == RENAME) test_fail("Shell rename timed out\n", 3);
            test_fail("Shell delete timed out\n", 4);
        }
        CHECK(wait == WAIT_OBJECT_0);
        while (PeekMessageW(&msg, 0, 0, 0, 1)) DispatchMessageW(&msg);
    }
}

void mainCRTStartup(void) {
    CHECK(!OleInitialize(0));
    register_class(L"NotifyFixture", receive);
    HANDLE hwnd = create_window(L"NotifyFixture", L"", HWND_MESSAGE);
    CHECK(CreateDirectoryW(ROOT, 0));
    CHECK(CreateDirectoryW(dir, 0));
    HANDLE file = CreateFileW(marker, 0x40000000, 7, 0, 1, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    Entry entry = {ILCreateFromPathW(dir), 0};
    Entry barrier = {ILCreateFromPathW(ROOT), 0};
    CHECK(entry.pidl && barrier.pidl);
    // SHCNRF_InterruptLevel | SHCNRF_ShellLevel | SHCNRF_NewDelivery
    DWORD id = SHChangeNotifyRegister(hwnd, 0x8003, 0x2381f, CHANGE, 1, &entry); // SHCNE_DISKEVENTS
    CHECK(id);
    // Registrations and explicit changes reach the same worker in order.
    // Keep the barrier outside items: the Shell suppresses filesystem
    // interrupts for a second after an explicit change in that directory.
    DWORD ready = SHChangeNotifyRegister(hwnd, 0x8002, UPDATE, CHANGE, 1, &barrier);
    CHECK(ready);
    SHChangeNotify(UPDATE, 0x2005, marker, 0); // SHCNF_PATHW | SHCNF_FLUSHNOWAIT
    await_event(UPDATE);
    file = CreateFileW(first, 0x40000000, 7, 0, 1, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE && CloseHandle(file));
    await_event(CREATE);
    CHECK(MoveFileW(first, second));
    await_event(RENAME);
    CHECK(DeleteFileW(second));
    await_event(DELETE);
    CHECK(SHChangeNotifyDeregister(id));
    CHECK(SHChangeNotifyDeregister(ready));
    ILFree(barrier.pidl);
    ILFree(entry.pidl);
    CHECK(DeleteFileW(marker));
    CHECK(RemoveDirectoryW(dir));
    CHECK(RemoveDirectoryW(ROOT));
    CHECK(DestroyWindow(hwnd));
    OleUninitialize();
    test_out("user_shell_notify ok\n");
    ExitProcess(0);
}
