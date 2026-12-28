#include "user_window.h"

static const WORD name[] = L"NtemuCreation", title[] = L"Create \x03a9";
static HANDLE parent, seen;
static unsigned reject, phase;

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg != WM_NCCREATE && msg != WM_CREATE) return 0;
    CHECK(hwnd && !wp && lp);
    const CREATESTRUCTW* cs = (const CREATESTRUCTW*)lp;
    CHECK(cs->lpCreateParams == &phase && cs->hInstance == instance);
    CHECK(cs->hwndParent == parent && cs->hMenu == (HANDLE)123);
    CHECK(cs->x == 11 && cs->y == 17 && cs->cx == 103 && cs->cy == 79);
    CHECK((cs->style & WS_CHILD) && (cs->dwExStyle & 0x20));
    CHECK(same_text(cs->lpszClass, name) && same_text(cs->lpszName, title));
    if (msg == WM_NCCREATE) {
        CHECK(phase == 0);
        phase = 1;
        seen = hwnd;
        return reject != WM_NCCREATE;
    }
    CHECK(phase == 1 && seen == hwnd);
    phase = 2;
    return reject == WM_CREATE ? -1 : 0;
}

static LONG_PTR __stdcall parent_proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    return msg == WM_NCCREATE;
}

static void attempt(unsigned failure) {
    phase = 0;
    reject = failure;
    HANDLE hwnd = CreateWindowExW(0x20, name, title, WS_CHILD, 11, 17, 103, 79,
                                  parent, (HANDLE)123, instance, &phase);
    CHECK(phase == (failure == WM_NCCREATE ? 1 : 2));
    if (failure) {
        CHECK(!hwnd && !IsWindow(seen));
    } else {
        CHECK(hwnd == seen && IsWindow(hwnd));
        CHECK(DestroyWindow(hwnd));
    }
    CHECK(IsWindow(parent));
}

void mainCRTStartup(void) {
    register_class(L"NtemuCreationParent", parent_proc);
    parent = create_window(L"NtemuCreationParent", L"Parent", 0);
    register_class(name, proc);
    attempt(WM_NCCREATE);
    attempt(WM_CREATE);
    attempt(0);
    CHECK(UnregisterClassW(name, instance));
    CHECK(DestroyWindow(parent));
    CHECK(UnregisterClassW(L"NtemuCreationParent", instance));
    test_out("user_window ok\n");
    ExitProcess(0);
}
