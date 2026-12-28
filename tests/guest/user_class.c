#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user_class: " #x "\n", __LINE__); } while (0)

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD GetLastError(void);
__declspec(dllimport) HANDLE LoadIconW(HANDLE, const WORD*);
__declspec(dllimport) HANDLE LoadCursorW(HANDLE, const WORD*);
__declspec(dllimport) HANDLE CreateWindowExW(DWORD, const WORD*, const WORD*, DWORD, int, int, int, int,
                                            HANDLE, HANDLE, HANDLE, void*);
__declspec(dllimport) BOOL DestroyWindow(HANDLE);
__declspec(dllimport) ULONG_PTR GetClassLongPtrW(HANDLE, int);
__declspec(dllimport) DWORD GetClassLongW(HANDLE, int);

typedef ULONG_PTR (*Proc)(HANDLE, DWORD, ULONG_PTR, ULONG_PTR);
typedef struct {
    DWORD size, style;
    Proc proc;
    int class_extra, window_extra;
    HANDLE instance, icon, cursor, background;
    const WORD *menu, *name;
    HANDLE small_icon;
} Class;
typedef WORD (*Register)(const Class*);
typedef BOOL (*Query)(HANDLE, const WORD*, Class*);
typedef BOOL (*Unregister)(const WORD*, HANDLE);

void mainCRTStartup(void) {
    HANDLE user = LoadLibraryW(L"user32.dll");
    HANDLE app = GetModuleHandleA(0), other = GetModuleHandleA("kernel32.dll");
    CHECK(user && app && other && app != other);
    Register add = (Register)GetProcAddress(user, "RegisterClassExW");
    Query query = (Query)GetProcAddress(user, "GetClassInfoExW");
    Unregister remove_class = (Unregister)GetProcAddress(user, "UnregisterClassW");
    Proc proc = (Proc)GetProcAddress(user, "DefWindowProcW");
    CHECK(add && query && remove_class && proc);

    const WORD *name = L"NtEmu\u00c4Class", *alias = L"ntemu\u00e4CLASS";
    Class wc = {sizeof(Class), 3, proc, 4, 16, app, 0, 0, (HANDLE)6, (const WORD*)42, name, 0};
    wc.icon = LoadIconW(0, (const WORD*)32512);
    wc.small_icon = LoadIconW(0, (const WORD*)32515);
    wc.cursor = LoadCursorW(0, (const WORD*)32512);
    CHECK(wc.icon && wc.small_icon && wc.icon != wc.small_icon && wc.cursor);
    Class info = {.size = sizeof(Class)};
    WORD atom = add(&wc);
    CHECK(atom >= 0xc000);
    const WORD *id = (const WORD*)(ULONG_PTR)atom;
    wc.name = alias;
    CHECK(!add(&wc) && GetLastError() == 1410);
    CHECK(query(app, alias, &info));
    CHECK(info.proc == proc && info.instance == app && info.style == 3);
    CHECK(info.class_extra == 4 && info.window_extra == 16);
    CHECK(info.background == wc.background && info.menu == wc.menu && info.name == alias);
    CHECK(info.icon == wc.icon && info.small_icon == wc.small_icon && info.cursor == wc.cursor);
    // A child has a control ID, not a loaded copy of the class menu.
    HANDLE parent = CreateWindowExW(0, L"Static", L"", 0x80000000, 0, 0, 80, 60, 0, 0, app, 0);
    CHECK(parent);
    HANDLE child = CreateWindowExW(0, id, L"", 0x40000000, 0, 0, 40, 30, parent, (HANDLE)17, app, 0);
    CHECK(child);
    CHECK(GetClassLongPtrW(child, -14) == (ULONG_PTR)wc.icon);
    CHECK(GetClassLongPtrW(child, -34) == (ULONG_PTR)wc.small_icon);
    CHECK(GetClassLongPtrW(child, -12) == (ULONG_PTR)wc.cursor);
    CHECK(GetClassLongPtrW(child, -10) == (ULONG_PTR)wc.background);
    CHECK(GetClassLongPtrW(child, -8) == (ULONG_PTR)wc.menu);
    CHECK(GetClassLongW(child, -20) == 4 && GetClassLongW(child, -18) == 16);
    CHECK(DestroyWindow(child) && DestroyWindow(parent));
    CHECK(query(app, id, &info) && info.name == id && info.proc == proc);
    CHECK(!query(other, id, &info) && GetLastError() == 1411);
    CHECK(!remove_class(name, other) && GetLastError() == 1411);

    wc.instance = other;
    wc.style = 1;
    CHECK(add(&wc) == atom);
    CHECK(query(other, name, &info) && info.style == 1 && info.instance == other);
    CHECK(query(app, id, &info) && info.style == 3);
    CHECK(remove_class(id, app));
    CHECK(!query(app, name, &info) && GetLastError() == 1411);
    CHECK(query(other, id, &info) && info.style == 1);
    parent = CreateWindowExW(0, L"Static", L"", 0x80000000, 0, 0, 80, 60, 0, 0, app, 0);
    child = CreateWindowExW(0, alias, L"", 0x40000000, 0, 0, 40, 30, parent, (HANDLE)17, 0, 0);
    CHECK(child && GetClassLongW(child, -26) == 1);
    CHECK(DestroyWindow(child) && DestroyWindow(parent));
    CHECK(remove_class(name, other));
    CHECK(!remove_class(id, other) && GetLastError() == 1411);
    CHECK(add(&wc) && remove_class(alias, other));
    wc.style = 0x4000; // CS_GLOBALCLASS is visible from another module.
    CHECK(add(&wc) && query(app, alias, &info) && info.instance == other);
    CHECK(!remove_class(alias, app) && remove_class(alias, other));
    static const WORD *controls[] = {L"Button", L"Edit", L"Static", L"ListBox", L"ScrollBar", L"ComboBox"};
    for (unsigned i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
        CHECK(query(0, controls[i], &info) && info.proc && info.window_extra >= 8);
        Proc system_proc = info.proc;
        CHECK(query(app, controls[i], &info) && info.proc == system_proc);
    }
    CHECK(query(0, L"#32770", &info) && info.proc);
    Proc dialog = info.proc;
    CHECK(query(0, (const WORD*)32770, &info) && info.proc == dialog);
    test_out("user_class ok\n");
    ExitProcess(0);
}
