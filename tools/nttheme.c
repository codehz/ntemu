// Session Aero publisher. Retain the atlas across classic intervals so
// existing clients can release their old theme handles asynchronously.
#include "../tests/guest/win.h"

#define API __declspec(dllimport)
API HANDLE LoadLibraryExW(const WORD*, HANDLE, DWORD);
API HANDLE CreateFileW(const WORD*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
API void* MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, ULONG_PTR);
API BOOL UnmapViewOfFile(void*);
API DWORD NtCreateSection(HANDLE*, DWORD, void*, ULONG_PTR*, DWORD, DWORD, HANDLE);
API DWORD GetCurrentProcessId(void);
API BOOL ProcessIdToSessionId(DWORD, DWORD*);
API const char* GetCommandLineA(void);
API int lstrcmpA(const char*, const char*);

// Private x64 UxTheme ABI, not a portable Windows API. The last handle is
// essential: without it the loader builds no session-mapped bitmap table.
typedef long (*LoadTheme)(HANDLE file, HANDLE resources, const WORD* path, const WORD* color,
                          const WORD* size, HANDLE* data, WORD* data_name, DWORD data_chars,
                          HANDLE* session, WORD* session_name, DWORD session_chars,
                          void* allocator, HANDLE* images, WORD dpi, DWORD flags);

typedef struct {
    WORD data[260], session[260];
    DWORD change;
} ThemeSection;
_Static_assert(sizeof(ThemeSection) == 0x414, "ThemeSection prefix");
static ThemeSection names;
static const WORD path[] = L"C:\\Windows\\Resources\\Themes\\aero\\aero.msstyles";
static const char* events[] = {"Local\\ntemu.theme.stop", "Local\\ntemu.theme.classic", "Local\\ntemu.theme.aero"};
static const char* commands[] = {"--stop", "--classic", "--aero"};

static void fail(const char* what, DWORD status) {
    char code[] = " 0x00000000\n";
    for (int i = 10; i >= 3; --i, status >>= 4) code[i] = "0123456789abcdef"[status & 15];
    test_out(what);
    test_fail(code, 1);
}

static HANDLE publish(void) {
    // The server currently runs desktop applications in Console (1).
    DWORD id;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &id) || id != 1)
        test_fail("nttheme requires console session 1\n", 1);
    BYTE* ux = LoadLibraryExW(L"uxtheme.dll", 0, 0x800);
    if (!ux || *(DWORD*)(ux + *(DWORD*)(ux + 60) + 8) != 0x2bcdff75)
        test_fail("nttheme requires x64 UxTheme 10.0.26100.9444\n", 1);
    LoadTheme load = (LoadTheme)GetProcAddress(ux, (const char*)92);
    HANDLE file = CreateFileW(path, 0x80000000, 1, 0, 3, 0, 0);
    HANDLE resources = LoadLibraryExW(path, 0, 0x22); // data file + image resource
    if (!load || file == INVALID_HANDLE_VALUE || !resources)
        test_fail("nttheme: missing Aero resources or loader\n", 1);
    HANDLE data, session, images;
    long hr = load(file, resources, path, L"NormalColor", L"NormalSize", &data, names.data, 260,
                   &session, names.session, 260, 0, &images, 0, 1);
    if (hr < 0) fail("Aero load (check msstyles and matching MUI)", hr);
    DWORD* header = MapViewOfFile(session, 2, 0, 0, 0);
    if (!header || !(header[0] & 1) || !header[2] || !names.data[0] || !names.session[0])
        test_fail("nttheme: incomplete theme sections\n", 1);
    names.change = 0; // server assigns the generation when registering
    UnmapViewOfFile(header);

    static WORD control[] = L"\\Sessions\\1\\Windows\\ThemeSection";
    struct { WORD length, capacity; WORD* buffer; } name = {sizeof(control)-2, sizeof(control), control};
    struct { DWORD size; HANDLE root; void* name; DWORD flags; void *sd, *qos; }
        attr = {48, 0, &name, 0x40, 0, 0};
    HANDLE section;
    ULONG_PTR size = 4096;
    DWORD status = NtCreateSection(&section, 0xf001f, &attr, &size, 4, 0x8000000, 0);
    if (status) fail("ThemeSection create", status);
    volatile ThemeSection* view = MapViewOfFile(section, 2, 0, 0, 0);
    if (!view) test_fail("ThemeSection map failed\n", 1);
    // Readers first check data[0]. Publish it last (x64 store ordering).
    for (int i = 259; i >= 0; --i) view->session[i] = names.session[i];
    view->change = names.change;
    for (int i = 259; i >= 0; --i) view->data[i] = names.data[i];
    UnmapViewOfFile((void*)view);
    return section;
}

static void activate(void) {
    typedef BOOL (*Register)(const void*);
    Register reg = (Register)GetProcAddress(GetModuleHandleA("user32.dll"), "RegisterUserApiHook");
    const WORD* dll = L"C:\\Windows\\System32\\uxtheme.dll";
    const WORD* entry = L"ThemeInitApiHook";
    struct { DWORD size; const WORD *dll, *entry, *dll32, *entry32; } hook = {40, dll, entry, dll, entry};
    if (!reg || !reg(&hook)) test_fail("nttheme: USER hook failed\n", 1);
}

void mainCRTStartup(void) {
    const char* arg = GetCommandLineA();
    BOOL quoted = 0;
    while (*arg && (quoted || (*arg != ' ' && *arg != '\t'))) {
        if (*arg++ == '"') quoted = !quoted;
    }
    while (*arg == ' ' || *arg == '\t') ++arg;
    for (int i = 0; i < 3; ++i) {
        if (!lstrcmpA(arg, commands[i])) {
            HANDLE event = OpenEventA(2, 0, events[i]);
            ExitProcess(!event || !SetEvent(event));
        }
    }
    if (*arg) test_fail("usage: nttheme [--stop|--classic|--aero]\n", 1);
    HANDLE section = publish();
    HANDLE requests[3];
    for (int i = 0; i < 3; ++i) {
        requests[i] = CreateEventA(0, 0, 0, events[i]);
        if (!requests[i]) test_fail("nttheme: control event failed\n", 1);
    }
    BOOL (*deactivate)(void) = GetProcAddress(GetModuleHandleA("user32.dll"), "UnregisterUserApiHook");
    if (!deactivate) test_fail("nttheme: missing hook removal\n", 1);
    activate();
    test_out("Aero ready\n");
    for (;;) {
        DWORD command = WaitForMultipleObjects(3, requests, 0, INFINITE);
        if (command > 2) fail("nttheme: wait", command);
        if (command == 2) activate();
        else if (!deactivate()) test_fail("nttheme: deactivation failed\n", 1);
        if (!command) break;
        test_out(command == 2 ? "Aero ready\n" : "Classic ready\n");
    }
    CloseHandle(section);
    ExitProcess(0);
}
