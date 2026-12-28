#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("user_class: " #x "\n", __LINE__); } while (0)

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD GetLastError(void);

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
