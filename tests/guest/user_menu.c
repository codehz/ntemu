#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user_menu: " #x "\n", __LINE__); } while (0)

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD GetLastError(void);

typedef HANDLE (*Create)(void);
typedef int (*Query)(HANDLE);

void mainCRTStartup(void) {
    HANDLE user = LoadLibraryW(L"user32.dll");
    CHECK(user);
    Create create = (Create)GetProcAddress(user, "CreateMenu");
    Create popup = (Create)GetProcAddress(user, "CreatePopupMenu");
    Query destroy = (Query)GetProcAddress(user, "DestroyMenu");
    Query valid = (Query)GetProcAddress(user, "IsMenu");
    Query count = (Query)GetProcAddress(user, "GetMenuItemCount");
    CHECK(create && popup && destroy && valid && count);

    HANDLE a = create(), b = popup();
    CHECK(a && b && a != b);
    CHECK(valid(a) && valid(b) && !valid(0));
    CHECK(count(a) == 0 && count(b) == 0);
    CHECK(destroy(a));
    CHECK(!valid(a) && count(a) == -1 && valid(b));
    CHECK(!destroy(a) && GetLastError() == 1401);

    // The freed slot can be reused, but its old generation must stay invalid.
    HANDLE replacement = create();
    CHECK(replacement && replacement != a && replacement != b);
    CHECK(!valid(a) && !destroy(a));
    CHECK(valid(replacement) && count(replacement) == 0);
    CHECK(destroy(replacement) && destroy(b));
    CHECK(!valid(replacement) && !valid(b));
    test_out("user_menu ok\n");
    ExitProcess(0);
}
