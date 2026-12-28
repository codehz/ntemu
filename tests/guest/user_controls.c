#include "user_window.h"

__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL UpdateWindow(HANDLE);
__declspec(dllimport) HANDLE SetFocus(HANDLE);
__declspec(dllimport) HANDLE GetFocus(void);
__declspec(dllimport) LONG_PTR SetWindowLongPtrW(HANDLE, int, LONG_PTR);
__declspec(dllimport) LONG_PTR CallWindowProcW(WNDPROC, HANDLE, DWORD, ULONG_PTR, LONG_PTR);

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
static WNDPROC original;
static int forwarded;
static HANDLE sender;
static ULONG_PTR command;

static LONG_PTR __stdcall subclass(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0xf5) ++forwarded;
    return CallWindowProcW(original, hwnd, msg, wp, lp);
}

static void click(HANDLE hwnd, ULONG_PTR id) {
    sender = 0;
    SendMessageW(hwnd, 0xf5, 0, 0);
    CHECK(sender == hwnd && command == id);
    CHECK(UpdateWindow(hwnd));
}

static DWORD indicator(HANDLE hwnd) {
    HANDLE dc = GetDC(hwnd);
    CHECK(dc);
    DWORD pixel = GetPixel(dc, 7, 40);
    CHECK(pixel != 0xffffffff && ReleaseDC(hwnd, dc));
    return pixel;
}

static LONG_PTR __stdcall parent_proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0x111) { // WM_COMMAND
        sender = (HANDLE)lp;
        command = wp;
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

static void edit_boundaries(HANDLE edit) {
    WORD text[16];
    CHECK(SendMessageW(edit, 0xc6, 0, 0)); // EM_CANUNDO
    CHECK(SendMessageW(edit, 0xc7, 0, 0)); // EM_UNDO
    CHECK(SendMessageW(edit, 0xd, 16, (LONG_PTR)text) == 6 && same_text(text, L"one\r\nX"));
    CHECK(SendMessageW(edit, 0xcf, 1, 0)); // EM_SETREADONLY
    SendMessageW(edit, 0xb1, 0, -1);
    SendMessageW(edit, 0x102, 'z', 1);
    CHECK(SendMessageW(edit, 0xd, 16, (LONG_PTR)text) == 6 && same_text(text, L"one\r\nX"));
    CHECK(SendMessageW(edit, 0xcf, 0, 0));

    // Use full-width selection offsets, not the packed 16-bit return value.
    static WORD lines[66001];
    for (int i = 0; i < 66000; i += 66) {
        for (int j = 0; j < 64; ++j) lines[i + j] = 'a' + j % 26;
        lines[i + 64] = '\r';
        lines[i + 65] = '\n';
    }
    CHECK(SendMessageW(edit, 0xc, 0, (LONG_PTR)lines));
    CHECK(SendMessageW(edit, 0xba, 0, 0) == 1001);
    SendMessageW(edit, 0xb1, 65934, 65940);
    DWORD start = 0, end = 0;
    SendMessageW(edit, 0xb0, (ULONG_PTR)&start, (LONG_PTR)&end);
    CHECK(start == 65934 && end == 65940);
    SendMessageW(edit, 0xb7, 0, 0); // EM_SCROLLCARET
    CHECK(SendMessageW(edit, 0xce, 0, 0) > 990);
    CHECK(SendMessageW(edit, 0xc, 0, (LONG_PTR)L"one\r\ntwo"));
    SendMessageW(edit, 0xb1, 6, 6);
    SendMessageW(edit, 0x201, 1, 0x00040001);
    SendMessageW(edit, 0x202, 0, 0x00040001);
    CHECK(UpdateWindow(edit));
    CHECK(SendMessageW(edit, 0xb0, 0, 0) == 0);
}

static void list_selection(HANDLE parent) {
    for (int multi = 0; multi <= 1; ++multi) {
        HANDLE list = child(parent, L"ListBox", L"", 1 | (multi ? 8 : 0), 8);
        CHECK(SendMessageW(list, 0x180, 0, (LONG_PTR)L"first") == 0);
        CHECK(SendMessageW(list, 0x180, 0, (LONG_PTR)L"second") == 1);
        sender = 0;
        if (multi) CHECK(!SendMessageW(list, 0x185, 1, 0)); // LB_SETSEL
        else CHECK(!SendMessageW(list, 0x186, 0, 0)); // LB_SETCURSEL
        CHECK(!sender);
        LONG_PTR height = SendMessageW(list, 0x1a1, 0, 0);
        CHECK(height > 0 && height < 40);
        LONG_PTR point = ((height + 2) << 16) | 4;
        SendMessageW(list, 0x201, 1, point);
        SendMessageW(list, 0x202, 0, point);
        CHECK(sender == list && command == 0x10008); // LBN_SELCHANGE
        CHECK(SendMessageW(list, 0x188, 0, 0) == 1); // LB_GETCURSEL
        CHECK(SendMessageW(list, 0x187, 1, 0) > 0); // LB_GETSEL
        CHECK(SendMessageW(list, 0x187, 0, 0) == multi);
        if (!multi) CHECK(DestroyWindow(list));
        else CHECK(UpdateWindow(list));
    }
}

void mainCRTStartup(void) {
    register_class(L"ControlsHost", parent_proc);
    HANDLE parent = CreateWindowExW(0, L"ControlsHost", L"", WS_POPUP | 0x12000000,
                                    0, 0, 320, 720, 0, 0, instance, 0);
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
    edit_boundaries(edit);
    list_selection(parent);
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
    HANDLE box = child(parent, L"Button", L"Enable", 3, 4); // BS_AUTOCHECKBOX
    DWORD blank = indicator(box);
    original = (WNDPROC)SetWindowLongPtrW(box, -4, (LONG_PTR)subclass);
    CHECK(original);
    click(box, 4);
    CHECK(forwarded == 1 && SendMessageW(box, 0xf0, 0, 0) == 1);
    CHECK(indicator(box) != blank);
    CHECK(SetWindowLongPtrW(box, -4, (LONG_PTR)original) == (LONG_PTR)subclass);
    click(box, 4);
    CHECK(forwarded == 1 && !SendMessageW(box, 0xf0, 0, 0));
    CHECK(indicator(box) == blank);
    HANDLE a = child(parent, L"Button", L"First", 0x20009, 5); // WS_GROUP | BS_AUTORADIOBUTTON
    HANDLE b = child(parent, L"Button", L"Second", 9, 6);
    HANDLE other = child(parent, L"Button", L"Independent", 0x20009, 7);
    DWORD empty = indicator(b);
    click(other, 7);
    click(a, 5);
    CHECK(SendMessageW(a, 0xf0, 0, 0) == 1);
    click(b, 6);
    CHECK(!SendMessageW(a, 0xf0, 0, 0) && SendMessageW(b, 0xf0, 0, 0) == 1);
    CHECK(SendMessageW(other, 0xf0, 0, 0) == 1);
    CHECK(UpdateWindow(a) && indicator(a) == empty && indicator(b) != empty);
    check_ink(box, 0, 30);
    check_ink(b, 0, 30);
    __declspec(dllimport) const WORD* GetCommandLineW(void);
    for (const WORD* p = GetCommandLineW(); *p; ++p) {
        if (*p == ' ' && same_text(p + 1, L"--preview")) Sleep(2500);
    }
    CHECK(DestroyWindow(parent));
    test_out("user_controls ok\n");
    ExitProcess(0);
}
