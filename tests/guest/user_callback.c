#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user_callback: " #x "\n", __LINE__); } while (0)

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);

typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR id, proc;
    DWORD time, x, y, private_data;
} Message;

static DWORD (*callback_return)(void*, DWORD, DWORD);
static ULONG_PTR (*dispatch)(const Message*);
static volatile DWORD stage;

// Use a pointer-sized return to check the complete __fnDWORD reply, not
// merely that the TIMERPROC ran. USER32 itself calls NtCallbackReturn.
static ULONG_PTR timer(HANDLE hwnd, DWORD message, ULONG_PTR id, DWORD tick) {
    CHECK(!hwnd && message == 0x113);
    (void)tick;
    if (id == 2) {
        CHECK(stage == 1);
        stage = 2;
        return 0x1122334455667788ull;
    }
    CHECK(id == 0x100000001ull && stage == 0);
    stage = 1;
    Message inner = {0, 0x113, 2, (ULONG_PTR)timer};
    CHECK(dispatch(&inner) == 0x1122334455667788ull);
    CHECK(stage == 2);
    stage = 3;
    return 0x76543210abcdef01ull;
}

void mainCRTStartup(void) {
    callback_return = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCallbackReturn");
    CHECK(callback_return && callback_return(0, 0, 0) == 0xc0000258);
    CHECK(LoadLibraryW(L"user32.dll"));
    dispatch = GetProcAddress(GetModuleHandleA("win32u.dll"), "NtUserDispatchMessage");
    CHECK(dispatch);
    Message outer = {0, 0x113, 0x100000001ull, (ULONG_PTR)timer};
    CHECK(dispatch(&outer) == 0x76543210abcdef01ull);
    CHECK(stage == 3);
    CHECK(callback_return(0, 0, 0) == 0xc0000258);
    test_out("user_callback ok\n");
    ExitProcess(0);
}
