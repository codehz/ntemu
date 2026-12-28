#include "user_window.h"

#define ERROR_CLASS_HAS_WINDOWS 1412
static const WORD name[] = L"NtemuDestroy";
static HANDLE parent, child;
static unsigned step;

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == WM_DESTROY || msg == WM_NCDESTROY) {
        CHECK(!wp && !lp && IsWindow(hwnd));
        // WM_DESTROY walks down the tree; WM_NCDESTROY unwinds it.
        CHECK(step < 4);
        CHECK(hwnd == (step == 0 || step == 3 ? parent : child));
        CHECK(msg == (step < 2 ? WM_DESTROY : WM_NCDESTROY));
        if (!step) CHECK(IsWindow(child));
        ++step;
    }
    return msg == WM_NCCREATE;
}

void mainCRTStartup(void) {
    register_class(name, proc);
    parent = create_window(name, L"Parent", 0);
    child = create_window(name, L"Child", parent);
    CHECK(child != parent);
    CHECK(!UnregisterClassW(name, instance) && GetLastError() == ERROR_CLASS_HAS_WINDOWS);
    CHECK(DestroyWindow(parent));
    CHECK(step == 4 && !IsWindow(parent) && !IsWindow(child));
    CHECK(!DestroyWindow(child) && !DestroyWindow(parent));
    CHECK(UnregisterClassW(name, instance));
    register_class(name, proc);
    CHECK(UnregisterClassW(name, instance));
    test_out("user_destroy ok\n");
    ExitProcess(0);
}
