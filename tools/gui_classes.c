#include "user_window.h"

__declspec(dllimport) void __stdcall SetLastError(DWORD);
__declspec(dllimport) BOOL __stdcall GetClassInfoExW(HANDLE, const WORD*, WNDCLASSEXW*);
__declspec(dllimport) LONG_PTR __stdcall DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);

static void result(BOOL success, DWORD error) {
    char digits[11];
    char* p = digits + sizeof(digits);
    *--p = 0;
    do {
        *--p = '0' + error % 10;
        error /= 10;
    } while (error);
    test_out(success ? "ok error=" : "failed error=");
    test_out(p);
}

static void probe(const char* label, const WORD* name, HANDLE parent) {
    WNDCLASSEXW wc;
    test_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    test_out(label);
    test_out(" query=");
    SetLastError(0);
    BOOL found = GetClassInfoExW(0, name, &wc);
    result(found, found ? 0 : GetLastError());

    if (parent) {
        test_out(" create=");
        SetLastError(0);
        HANDLE child = CreateWindowExW(0, name, L"", WS_CHILD, 0, 0, 64, 24, parent, (HANDLE)1, instance, 0);
        result(child != 0, child ? 0 : GetLastError());
        if (child) CHECK(DestroyWindow(child));
    }
    test_out("\n");
}

void mainCRTStartup(void) {
    static const WORD name[] = L"NtemuGuiClassesParent";
    register_class(name, DefWindowProcW);
    HANDLE parent = create_window(name, L"", 0);
    probe("Button", L"Button", parent);
    probe("Edit", L"Edit", parent);
    probe("Static", L"Static", parent);
    probe("ListBox", L"ListBox", parent);
    probe("ScrollBar", L"ScrollBar", parent);
    probe("ComboBox", L"ComboBox", parent);
    probe("#32770", L"#32770", 0);
    probe("dialog atom", (const WORD*)32770, 0);
    CHECK(DestroyWindow(parent));
    CHECK(UnregisterClassW(name, instance));
    test_out("gui_classes done\n");
    ExitProcess(0);
}
