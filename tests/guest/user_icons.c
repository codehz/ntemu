#include "user_window.h"

#define API __declspec(dllimport)
API HANDLE LoadCursorW(HANDLE, const WORD*);
API HANDLE LoadIconW(HANDLE, const WORD*);
API HANDLE LoadImageW(HANDLE, const WORD*, unsigned, int, int, unsigned);
API BOOL DestroyCursor(HANDLE);
API BOOL DestroyIcon(HANDLE);
API HANDLE CreateMenu(void);
API BOOL DestroyMenu(HANDLE);
API BOOL IsMenu(HANDLE);

#define RES(id) ((const WORD*)(ULONG_PTR)(id))

void mainCRTStartup(void) {
    HANDLE arrow = LoadCursorW(0, RES(32512));
    HANDLE app = LoadIconW(0, RES(32512));
    HANDLE hand = LoadCursorW(0, RES(32649));
    HANDLE warning = LoadIconW(0, RES(32515));
    CHECK(arrow && app && arrow != app);
    CHECK(hand && hand != arrow && warning && warning != app);
    CHECK(!IsMenu(arrow) && !IsWindow(app));
    CHECK(LoadCursorW(0, RES(32512)) == arrow);
    CHECK(LoadIconW(0, RES(32512)) == app);
    CHECK(LoadImageW(0, RES(32512), 1, 16, 16, 0x8000) == app);
    CHECK(!LoadIconW(0, RES(32649)));
    CHECK(!LoadCursorW(0, RES(1234)));

    HANDLE menu = CreateMenu();
    CHECK(menu && !DestroyIcon(menu) && IsMenu(menu));
    CHECK(DestroyMenu(menu));
    CHECK(!DestroyMenu(arrow) && !DestroyCursor((HANDLE)((ULONG_PTR)arrow ^ 0x10000)));
    CHECK(DestroyCursor(arrow) && DestroyIcon(app));
    CHECK(LoadCursorW(0, RES(32512)) == arrow);
    CHECK(LoadIconW(0, RES(32512)) == app);
    test_out("user_icons ok\n");
    ExitProcess(0);
}
