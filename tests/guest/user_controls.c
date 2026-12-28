#include "user_window.h"

__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL UpdateWindow(HANDLE);
__declspec(dllimport) HANDLE SetFocus(HANDLE);
__declspec(dllimport) HANDLE GetFocus(void);

__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) DWORD GetPixel(HANDLE, int, int);

static void check_ink(HANDLE hwnd, int left, int top) {
    HANDLE dc = GetDC(hwnd);
    CHECK(dc);
    int ink = 0, paper = 0;
    for (int y = top; y < top + 20 && !(ink && paper); ++y) {
        for (int x = left; x < left + 50; ++x) {
            DWORD pixel = GetPixel(dc, x, y);
            CHECK(pixel != 0xffffffff);
            ink |= (pixel & 255) < 128;
            paper |= (pixel & 255) > 200;
        }
    }
    CHECK(ink && paper);
    CHECK(ReleaseDC(hwnd, dc));
}

static HANDLE button;
static int clicks, changes;

static LONG_PTR __stdcall parent_proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0x111) { // WM_COMMAND
        if (wp == 3 && (HANDLE)lp == button) ++clicks;
        if (wp == 0x03000001) ++changes; // EN_CHANGE
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HANDLE child(HANDLE parent, const WORD* cls, const WORD* title, DWORD style, ULONG_PTR id) {
    HANDLE hwnd = CreateWindowExW(0, cls, title, WS_CHILD | 0x10000000 | style,
                                  0, (id - 1) * 90, 280, 80, parent, (HANDLE)id, instance, 0);
    CHECK(hwnd && UpdateWindow(hwnd));
    return hwnd;
}

void mainCRTStartup(void) {
    register_class(L"ControlsHost", parent_proc);
    HANDLE parent = CreateWindowExW(0, L"ControlsHost", L"", WS_POPUP | 0x12000000,
                                    0, 0, 320, 300, 0, 0, instance, 0);
    CHECK(parent && UpdateWindow(parent));
    HANDLE edit = child(parent, L"Edit", L"one", 0x003011c4, 1);
    SetFocus(edit);
    CHECK(GetFocus() == edit);
    SendMessageW(edit, 0xb1, 3, 3); // EM_SETSEL
    SendMessageW(edit, 0x102, '\r', 1);
    SendMessageW(edit, 0x102, 'X', 1);
    WORD text[64];
    CHECK(SendMessageW(edit, 0xd, 64, (LONG_PTR)text) == 6 && same_text(text, L"one\r\nX"));
    CHECK(SendMessageW(edit, 0xba, 0, 0) == 2 && changes >= 2);
    SendMessageW(edit, 0xb1, 5, 6);
    SendMessageW(edit, 0xc2, 1, (LONG_PTR)L"two"); // EM_REPLACESEL
    CHECK(SendMessageW(edit, 0xd, 64, (LONG_PTR)text) == 8 && same_text(text, L"one\r\ntwo"));
    CHECK(UpdateWindow(edit));
    check_ink(edit, 0, 0);
    HANDLE label = child(parent, L"Static", L"Label", 0, 2);
    CHECK(SendMessageW(label, 0xc, 0, (LONG_PTR)L"Ready"));
    CHECK(SendMessageW(label, 0xd, 64, (LONG_PTR)text) == 5 && same_text(text, L"Ready"));
    CHECK(UpdateWindow(label));
    check_ink(label, 0, 0);
    button = child(parent, L"Button", L"Apply", 0, 3);
    check_ink(button, 115, 30);
    SendMessageW(button, 0xf5, 0, 0); // BM_CLICK
    CHECK(clicks == 1);
    SendMessageW(button, 0x201, 1, 0x000a000a);
    CHECK(SendMessageW(button, 0xf2, 0, 0) & 4); // BST_PUSHED
    SendMessageW(button, 0x202, 0, 0x000a000a);
    CHECK(clicks == 2);
    CHECK(DestroyWindow(parent));
    test_out("user_controls ok\n");
    ExitProcess(0);
}
