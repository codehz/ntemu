// One-shot Aero publisher for an isolated ntemu console session. Keep the
// sections and their public GDI bitmaps alive until the consumer group exits.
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
static const char stop_name[] = "Local\\ntemu.theme.stop";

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
    header[1] = names.change = 1;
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
    typedef BOOL (*Register)(const void*);
    Register reg = (Register)GetProcAddress(GetModuleHandleA("user32.dll"), "RegisterUserApiHook");
    const WORD* dll = L"C:\\Windows\\System32\\uxtheme.dll";
    const WORD* entry = L"ThemeInitApiHook";
    struct { DWORD size; const WORD *dll, *entry, *dll32, *entry32; } hook = {40, dll, entry, dll, entry};
    if (!reg || !reg(&hook)) test_fail("nttheme: USER hook failed\n", 1);
    UnmapViewOfFile((void*)view);
    return section;
}

void mainCRTStartup(void) {
    const char* arg = GetCommandLineA();
    BOOL quoted = 0;
    while (*arg && (quoted || (*arg != ' ' && *arg != '\t'))) {
        if (*arg++ == '"') quoted = !quoted;
    }
    while (*arg == ' ' || *arg == '\t') ++arg;
    if (!lstrcmpA(arg, "--stop")) {
        HANDLE event = OpenEventA(2, 0, stop_name);
        ExitProcess(!event || !SetEvent(event));
    }
    if (*arg) test_fail("usage: nttheme [--stop]\n", 1);
    HANDLE stop = CreateEventA(0, 1, 0, stop_name);
    if (!stop) test_fail("nttheme: stop event failed\n", 1);
    HANDLE section = publish();
    test_out("Aero ready\n");
    DWORD result = WaitForSingleObject(stop, INFINITE);
    CloseHandle(section);
    ExitProcess(result != WAIT_OBJECT_0);
}
