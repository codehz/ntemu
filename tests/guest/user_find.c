#include "user_window.h"

#define GWLP_USERDATA (-21)
#define GWL_STYLE (-16)
typedef BOOL (__stdcall *ENUMPROC)(HANDLE, LONG_PTR);
__declspec(dllimport) BOOL EnumWindows(ENUMPROC, LONG_PTR);
__declspec(dllimport) BOOL EnumChildWindows(HANDLE, ENUMPROC, LONG_PTR);
__declspec(dllimport) BOOL EnumThreadWindows(DWORD, ENUMPROC, LONG_PTR);
__declspec(dllimport) HANDLE FindWindowW(const WORD*, const WORD*);
__declspec(dllimport) HANDLE FindWindowExW(HANDLE, HANDLE, const WORD*, const WORD*);
__declspec(dllimport) HANDLE GetParent(HANDLE);
__declspec(dllimport) HANDLE SetParent(HANDLE, HANDLE);
__declspec(dllimport) BOOL IsChild(HANDLE, HANDLE);
__declspec(dllimport) BOOL IsWindowVisible(HANDLE);
__declspec(dllimport) BOOL IsWindowUnicode(HANDLE);
__declspec(dllimport) int GetClassNameW(HANDLE, WORD*, int);
__declspec(dllimport) DWORD GetWindowThreadProcessId(HANDLE, DWORD*);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) DWORD GetCurrentProcessId(void);
__declspec(dllimport) BOOL SetPropW(HANDLE, const WORD*, HANDLE);
__declspec(dllimport) HANDLE GetPropW(HANDLE, const WORD*);
__declspec(dllimport) HANDLE RemovePropW(HANDLE, const WORD*);
__declspec(dllimport) LONG_PTR GetWindowLongPtrW(HANDLE, int);
__declspec(dllimport) LONG_PTR SetWindowLongPtrW(HANDLE, int, LONG_PTR);

static const WORD name[] = L"NtemuFind";
static HANDLE top, other, child, message;
static unsigned found;

static BOOL __stdcall visit(HANDLE hwnd, LONG_PTR param) {
    CHECK(param == (LONG_PTR)&found);
    CHECK(hwnd != message);
    unsigned bit = hwnd == top ? 1 : hwnd == other ? 2 : hwnd == child ? 4 : 0;
    CHECK(!(found & bit));
    found |= bit;
    return 1;
}

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    return msg == WM_NCCREATE;
}

void mainCRTStartup(void) {
    register_class(name, proc);
    top = create_window(name, L"First", 0);
    other = create_window(name, L"Second", 0);
    child = create_window(name, L"Child", top);
    message = create_window(name, L"Message", HWND_MESSAGE);
    CHECK(!IsWindowVisible(top) && !IsWindowVisible(message));
    CHECK(IsWindowUnicode(child) && (GetWindowLongPtrW(child, GWL_STYLE) & WS_CHILD));
    DWORD pid = 0;
    CHECK(GetWindowThreadProcessId(message, &pid) == GetCurrentThreadId());
    CHECK(pid == GetCurrentProcessId());
    WORD buf[32];
    CHECK(GetClassNameW(message, buf, 32) == sizeof(name) / sizeof(WORD) - 1);
    CHECK(same_text(buf, name));

    CHECK(FindWindowW(name, L"First") == top);
    CHECK(FindWindowW(name, L"Second") == other);
    CHECK(!FindWindowW(name, L"Child"));
    CHECK(FindWindowExW(HWND_MESSAGE, 0, name, L"Message") == message);
    CHECK(!FindWindowExW(HWND_MESSAGE, message, name, 0));
    CHECK(EnumWindows(visit, (LONG_PTR)&found) && found == 3);
    found = 0;
    CHECK(EnumThreadWindows(GetCurrentThreadId(), visit, (LONG_PTR)&found) && found == 3);
    found = 0;
    EnumChildWindows(top, visit, (LONG_PTR)&found);
    CHECK(found == 4);

    CHECK(!GetParent(top) && GetParent(child) == top && IsChild(top, child));
    CHECK(FindWindowExW(top, 0, name, 0) == child);
    CHECK(SetParent(child, other) == top);
    CHECK(GetParent(child) == other && !IsChild(top, child) && IsChild(other, child));
    CHECK(!FindWindowExW(top, 0, name, 0));
    CHECK(FindWindowExW(other, 0, name, L"Child") == child);

    const LONG_PTR value = 0x12345678abcdefLL;
    CHECK(!SetWindowLongPtrW(message, GWLP_USERDATA, value));
    CHECK(GetWindowLongPtrW(message, GWLP_USERDATA) == value);
    CHECK(SetPropW(message, L"NtemuKey", top));
    CHECK(GetPropW(message, L"NtemuKey") == top && !GetPropW(top, L"NtemuKey"));
    CHECK(SetPropW(message, L"NtemuKey", other));
    CHECK(RemovePropW(message, L"NtemuKey") == other);
    CHECK(!GetPropW(message, L"NtemuKey") && !RemovePropW(message, L"NtemuKey"));
    // Repeated atom lookups must observe overwrites, removals and destruction.
    const WORD* atom = (const WORD*)0x4321;
    CHECK(SetPropW(message, atom, top));
    CHECK(GetPropW(message, atom) == top && GetPropW(message, atom) == top);
    CHECK(SetPropW(message, atom, other) && GetPropW(message, atom) == other);
    CHECK(RemovePropW(message, atom) == other && !GetPropW(message, atom));
    CHECK(SetPropW(message, atom, top) && GetPropW(message, atom) == top);
    CHECK(SetWindowLongPtrW(message, GWLP_USERDATA, 0) == value);
    CHECK(!GetWindowLongPtrW(message, GWLP_USERDATA));

    CHECK(DestroyWindow(message) && !FindWindowExW(HWND_MESSAGE, 0, name, 0));
    CHECK(!GetPropW(message, atom));
    CHECK(DestroyWindow(top) && IsWindow(child));
    CHECK(DestroyWindow(other) && !IsWindow(child));
    CHECK(UnregisterClassW(name, instance));
    test_out("user_find ok\n");
    ExitProcess(0);
}
