#include "user_window.h"

typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wp;
    LONG_PTR lp;
    DWORD time;
    long x, y;
    DWORD private_data;
} MSG;
__declspec(dllimport) const WORD* GetCommandLineW(void);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL TranslateMessage(const MSG*);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) BOOL UpdateWindow(HANDLE);
__declspec(dllimport) HANDLE SetFocus(HANDLE);
__declspec(dllimport) void PostQuitMessage(int);
typedef struct { DWORD size; int item[4], button[4]; DWORD state; HANDLE combo, edit, list; } ComboInfo;
__declspec(dllimport) BOOL GetComboBoxInfo(HANDLE, ComboInfo*);

static unsigned notices;
static BOOL interactive;
static LONG_PTR __stdcall host_proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (interactive && msg == WM_DESTROY) PostQuitMessage(0);
    if (msg == 0x111 && (WORD)wp == 1 && (wp >> 16) < 16) notices |= 1u << (wp >> 16);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void mainCRTStartup(void) {
    for (const WORD* p = GetCommandLineW(); *p; ++p)
        if (*p == ' ' && same_text(p + 1, L"--interactive")) interactive = 1;
    register_class(L"ComboHost", host_proc);
    HANDLE parent = CreateWindowExW(0, L"ComboHost", L"Choose Beta - Esc to finish", 0x12cf0000,
                                    140, 140, 360, 260, 0, 0, instance, 0);
    CHECK(parent && UpdateWindow(parent));
    HANDLE combo = CreateWindowExW(0, L"ComboBox", L"", 0x50200042, 18, 18, 260, 150,
                                   parent, (HANDLE)1, instance, 0);
    CHECK(combo);
    ComboInfo info = {sizeof(info)};
    CHECK(GetComboBoxInfo(combo, &info) && info.combo == combo && IsWindow(info.edit) && IsWindow(info.list));
    CHECK(info.item[0] < info.item[2] && info.item[2] <= info.button[0] && info.button[0] < info.button[2]);
    CHECK(SendMessageW(combo, 0x143, 0, (LONG_PTR)L"Alpha") == 0);
    CHECK(SendMessageW(combo, 0x143, 0, (LONG_PTR)L"Beta") == 1);
    CHECK(SendMessageW(combo, 0x143, 0, (LONG_PTR)L"Gamma") == 2);
    SetFocus(combo);
    CHECK(SendMessageW(combo, 0xc, 0, (LONG_PTR)L"draft"));
    WORD text[32];
    CHECK(SendMessageW(combo, 0xd, 32, (LONG_PTR)text) == 5 && same_text(text, L"draft"));
    CHECK(SendMessageW(combo, 0x14e, 0, 0) == 0); // CB_SETCURSEL
    CHECK(SendMessageW(combo, 0xd, 32, (LONG_PTR)text) == 5 && same_text(text, L"Alpha"));
    CHECK(UpdateWindow(combo));
    notices = 0;
    if (interactive) {
        MSG msg;
        BOOL result;
        while ((result = GetMessageW(&msg, 0, 0, 0)) > 0) {
            if (msg.message == 0x100 && msg.wp == 27 && !SendMessageW(combo, 0x157, 0, 0)) break;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        CHECK(result >= 0);
        if (!result) ExitProcess(0);
    } else {
        SendMessageW(combo, 0x14f, 1, 0); // CB_SHOWDROPDOWN
        CHECK(SendMessageW(combo, 0x157, 0, 0)); // CB_GETDROPPEDSTATE
        SendMessageW(combo, 0x100, 40, 1); // Down
        SendMessageW(combo, 0x100, 13, 1); // Enter
    }
    CHECK(!SendMessageW(combo, 0x157, 0, 0));
    CHECK(SendMessageW(combo, 0x147, 0, 0) == 1);
    CHECK(SendMessageW(combo, 0xd, 32, (LONG_PTR)text) == 4 && same_text(text, L"Beta"));
    CHECK((notices & 0x182) == 0x182); // CBN_DROPDOWN, SELCHANGE, CLOSEUP
    CHECK(DestroyWindow(parent) && !IsWindow(combo));
    test_out("user_combo ok\n");
    ExitProcess(0);
}
