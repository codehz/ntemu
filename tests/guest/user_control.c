#include "user_window.h"

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) LONG_PTR GetWindowLongPtrW(HANDLE, int);
__declspec(dllimport) LONG_PTR SetWindowLongPtrW(HANDLE, int, LONG_PTR);
__declspec(dllimport) long SetWindowLongW(HANDLE, int, long);
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) BOOL GetTextMetricsW(HANDLE, void*);

static unsigned char* (*map_desktop_object)(HANDLE);
static int destroyed;

// Compare USER32's client view with the server-backed GetWindowLongPtr path.
static LONG_PTR __stdcall control(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == WM_NCCREATE || msg == WM_NCDESTROY) {
        unsigned char* wnd = map_desktop_object(hwnd);
        CHECK(wnd);
        volatile LONG_PTR* bytes = *(volatile LONG_PTR**)(wnd + 0x128);
        CHECK(bytes);
        if (msg == WM_NCCREATE) {
            CHECK(!bytes[0] && !bytes[1]);
            CHECK(!SetWindowLongPtrW(hwnd, 0, (LONG_PTR)hwnd));
            CHECK(!SetWindowLongW(hwnd, 12, 42));
            return 1;
        }
        CHECK(bytes[0] == (LONG_PTR)hwnd && bytes[1] == (42LL << 32));
        CHECK(GetWindowLongPtrW(hwnd, 8) == bytes[1]);
        CHECK(SetWindowLongPtrW(hwnd, 0, 0) == (LONG_PTR)hwnd && !bytes[0]);
        ++destroyed;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void mainCRTStartup(void) {
    HANDLE screen = GetDC(0);
    int metrics[15];
    CHECK(screen && GetTextMetricsW(screen, metrics) && metrics[0] > 0);
    CHECK(ReleaseDC(0, screen));
    WNDCLASSEXW wc;
    test_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = control;
    wc.cbWndExtra = 16;
    wc.hInstance = instance = GetModuleHandleW(0);
    wc.lpszClassName = L"ControlStorage";
    CHECK(RegisterClassExW(&wc));
    map_desktop_object = GetProcAddress(GetModuleHandleA("win32u.dll"), "NtUserMapDesktopObject");
    CHECK(map_desktop_object);
    HANDLE parent = create_window(wc.lpszClassName, L"", 0);
    HANDLE child = create_window(wc.lpszClassName, L"", parent);
    CHECK(DestroyWindow(child) && destroyed == 1);
    HANDLE (*create_a)(DWORD, const char*, const char*, DWORD, int, int, int, int,
                       HANDLE, HANDLE, HANDLE, void*) = GetProcAddress(GetModuleHandleA("user32.dll"), "CreateWindowExA");
    LONG_PTR (*send_a)(HANDLE, DWORD, ULONG_PTR, LONG_PTR) = GetProcAddress(GetModuleHandleA("user32.dll"), "SendMessageA");
    CHECK(create_a && send_a);
    HANDLE label = create_a(0, "Static", "odd", WS_CHILD, 0, 0, 60, 20, parent, 0, instance, 0);
    WORD wide[4];
    CHECK(label && SendMessageW(label, 0xd, 4, (LONG_PTR)wide) == 3);
    CHECK(wide[0] == 'o' && wide[1] == 'd' && wide[2] == 'd' && !wide[3]);
    CHECK(send_a(label, 0xc, 0, (LONG_PTR)"abcd"));
    char bytes[6] = {0, 0, 0, '!', 0, 0};
    CHECK(send_a(label, 0xd, 3, (LONG_PTR)bytes) == 2);
    CHECK(bytes[0] == 'a' && bytes[1] == 'b' && !bytes[2] && bytes[3] == '!');
    CHECK(DestroyWindow(label));

    HANDLE controls = LoadLibraryW(L"comctl32.dll");
    CHECK(controls);
    // EM_FILELINEINDEX belongs to the v6 Edit, not the USER32 system class.
    HANDLE edit = CreateWindowExW(0, L"Edit", L"", WS_CHILD | 0x84, // ES_MULTILINE | ES_AUTOHSCROLL
                                  0, 0, 320, 100, parent, 0, instance, 0);
    CHECK(edit);
    static WORD lines[66001];
    for (int i = 0; i < 66000; i += 66) {
        for (int j = 0; j < 64; ++j) lines[i + j] = 'a' + j % 26;
        lines[i + 64] = '\r';
        lines[i + 65] = '\n';
    }
    CHECK(SendMessageW(edit, 0xc, 0, (LONG_PTR)lines));
    CHECK(SendMessageW(edit, 0x1514, 999, 0) == 65934); // EM_FILELINEINDEX
    CHECK(DestroyWindow(edit));
    // No ICC_BAR_CLASSES: v6 must register its status bar on demand.
    HANDLE bar = CreateWindowExW(0, L"msctls_statusbar32", 0, WS_CHILD,
                                 0, 0, 320, 20, parent, 0, instance, 0);
    CHECK(bar && SendMessageW(bar, 0x406, 0, 0) == 1); // SB_GETPARTS
    CHECK(DestroyWindow(bar));
    struct Init { DWORD size, classes; } init = {sizeof(init), 1}; // ICC_LISTVIEW_CLASSES
    BOOL (*initialize)(const struct Init*) = GetProcAddress(controls, "InitCommonControlsEx");
    CHECK(initialize && initialize(&init));
    HANDLE list = CreateWindowExW(0, L"SysListView32", 0, WS_CHILD | 1, // LVS_REPORT
                                  0, 0, 320, 240, parent, 0, instance, 0);
    CHECK(list);
    HANDLE header = (HANDLE)SendMessageW(list, 0x101f, 0, 0); // LVM_GETHEADER
    CHECK(header && IsWindow(header));
    CHECK(SendMessageW(list, 0x1028, 0, 0) > 0); // LVM_GETCOUNTPERPAGE
    CHECK(DestroyWindow(list));
    CHECK(DestroyWindow(parent) && destroyed == 2);
    CHECK(UnregisterClassW(wc.lpszClassName, instance));
    test_out("user_control ok\n");
    ExitProcess(0);
}
