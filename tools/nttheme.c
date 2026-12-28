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
API int lstrcmpW(const WORD*, const WORD*);
API long RegOpenCurrentUser(DWORD, HANDLE*);
API long RegOpenKeyExW(HANDLE, const WORD*, DWORD, DWORD, HANDLE*);
API long RegQueryValueExW(HANDLE, const WORD*, DWORD*, DWORD*, BYTE*, DWORD*);
API long RegNotifyChangeKeyValue(HANDLE, BOOL, DWORD, HANDLE, BOOL);
API long RegCloseKey(HANDLE);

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
enum { STOP, CLASSIC, AERO, RELOAD, SET_LIGHT, SET_DARK, SET_CONTRAST, COMMAND_COUNT };
static const struct { const char *arg, *event; } commands[COMMAND_COUNT] = {
    {"--stop", "Local\\ntemu.theme.stop"},
    {"--classic", "Local\\ntemu.theme.classic"},
    {"--aero", "Local\\ntemu.theme.aero"},
    {"--reload", "Local\\ntemu.theme.reload"},
    {"--light", "Local\\ntemu.theme.light"},
    {"--dark", "Local\\ntemu.theme.dark"},
    {"--high-contrast", "Local\\ntemu.theme.high-contrast"},
};

enum { LIGHT, DARK, CONTRAST, LIGHT_APPS, DARK_APPS };
#define HKCU ((HANDLE)(long)0x80000001)
static const WORD personalize[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
static const WORD contrast[] = L"Control Panel\\Accessibility\\High Contrast";

static BOOL uses_light(HANDLE key, const WORD* name) {
    DWORD value, type, size = sizeof(value);
    return RegQueryValueExW(key, name, 0, &type, (BYTE*)&value, &size) ||
           type != 4 || size != sizeof(value) || value != 0;
}

static BOOL high_contrast(HANDLE key) {
    union { DWORD number; WORD text[16]; } flags;
    DWORD type, size = sizeof(flags);
    if (RegQueryValueExW(key, L"Flags", 0, &type, (BYTE*)&flags, &size)) return 0;
    if (type == 4 && size == sizeof(DWORD)) return flags.number & 1;
    // Windows stores the HCF_* mask as decimal REG_SZ. Only bit zero matters.
    if (type != 1 || size % sizeof(WORD)) return 0;
    DWORD n = size / sizeof(WORD);
    if (n && !flags.text[n - 1]) --n;
    for (DWORD i = 0; i < n; ++i)
        if (flags.text[i] < '0' || flags.text[i] > '9') return 0;
    return n && (flags.text[n - 1] & 1);
}

// DWM AccentColor stores AABBGGRR. Keep black distinct from a missing value.
static DWORD registry_accent(void) {
    HANDLE key;
    DWORD value, type, size = sizeof(value);
    if (RegOpenKeyExW(HKCU, L"Software\\Microsoft\\Windows\\DWM", 0, 1, &key)) return 0xffffffff;
    BOOL valid = !RegQueryValueExW(key, L"AccentColor", 0, &type, (BYTE*)&value, &size) &&
                 type == 4 && size == sizeof(value);
    RegCloseKey(key);
    return valid ? value & 0xffffff : 0xffffffff;
}

// The pinned UxTheme maps SystemAccentLight3..Dark3 to palette slots
// 1..7. Ask the DLL for the name and color, but check the current registry
// snapshot: a palette-only edit can leave its process cache stale.
static DWORD immersive_accent(DWORD mode) {
    HANDLE key;
    DWORD palette[8], type, size = sizeof(palette);
    if (RegOpenKeyExW(HKCU, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent", 0, 1, &key))
        return registry_accent();
    BOOL valid = !RegQueryValueExW(key, L"AccentPalette", 0, &type, (BYTE*)palette, &size) &&
                 type == 3 && size == sizeof(palette);
    RegCloseKey(key);
    if (!valid) return registry_accent();

    HANDLE ux = GetModuleHandleA("uxtheme.dll");
    DWORD (*lookup)(const WORD*) = GetProcAddress(ux, (const char*)96);
    DWORD (*preference)(BOOL, BOOL) = GetProcAddress(ux, "GetImmersiveUserColorSetPreference");
    DWORD (*color)(DWORD, DWORD, BOOL, DWORD) = GetProcAddress(ux, "GetImmersiveColorFromColorSetEx");
    if (!lookup || !preference || !color) return registry_accent();
    BOOL dark = mode == DARK || mode == DARK_APPS;
    DWORD id = lookup(dark ? L"ImmersiveSystemAccentLight1" : L"ImmersiveSystemAccentDark1");
    if (id < 1 || id > 7) return registry_accent();
    DWORD set = preference(1, 0);
    DWORD value = color(set, id, 1, 0);
    // A cached set may still reference the previous accent. Only accept
    // opaque entries that belong to the current palette generation.
    if ((value >> 24) != 0xff) return registry_accent();
    if (((palette[id - 1] ^ value) & 0xffffff) != 0) return palette[id - 1] & 0xffffff;
    return value & 0xffffff;
}

static DWORD registry_mode(void) {
    HANDLE key;
    if (!RegOpenKeyExW(HKCU, contrast, 0, 1, &key)) {
        BOOL enabled = high_contrast(key);
        RegCloseKey(key);
        if (enabled) return CONTRAST;
    }
    if (RegOpenKeyExW(HKCU, personalize, 0, 1, &key)) return LIGHT;
    BOOL apps = uses_light(key, L"AppsUseLightTheme");
    BOOL system = uses_light(key, L"SystemUsesLightTheme");
    RegCloseKey(key);
    if (apps == system) return apps ? LIGHT : DARK;
    return apps ? LIGHT_APPS : DARK_APPS;
}

static DWORD startup_mode(DWORD fallback) {
    WORD value[32];
    DWORD n = GetEnvironmentVariableW(L"NTEMU_COLOR_MODE", value, 32);
    if (n && n < 32) {
        if (!lstrcmpW(value, L"light")) return LIGHT;
        if (!lstrcmpW(value, L"dark")) return DARK;
        if (!lstrcmpW(value, L"high-contrast")) return CONTRAST;
    }
    return fallback;
}

// Watch above the leaves to catch creation/deletion on a fresh profile.
// Notifications are one-shot; always rearm before sampling the values.
static BOOL watch(HANDLE key, HANDLE event) {
    return key && event && !RegNotifyChangeKeyValue(key, 1, 1 | 4, event, 1);
}

static void fail(const char* what, DWORD status) {
    char code[] = " 0x00000000\n";
    for (int i = 10; i >= 3; --i, status >>= 4) code[i] = "0123456789abcdef"[status & 15];
    test_out(what);
    test_fail(code, 1);
}

typedef BOOL (*Parameters)(DWORD, DWORD, void*, DWORD);

static HANDLE publish(Parameters set) {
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
    if (!set(0x10003, 1, 0, 0)) test_fail("nttheme: cannot request DPI resources\n", 1);
    long hr = load(file, resources, path, L"NormalColor", L"NormalSize", &data, names.data, 260,
                   &session, names.session, 260, 0, &images, 0, 1);
    set(0x10003, 0, 0, 0);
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

// Borrow UxTheme's state strips. Properties 3..6 are the available image
// plateaus in this Aero build. Not every class supplies every plateau.
static void publish_images(Parameters set) {
    static unsigned long long published;
    HANDLE ux = GetModuleHandleA("uxtheme.dll");
    HANDLE (*open)(HANDLE, const WORD*, DWORD) = GetProcAddress(ux, "OpenThemeDataForDpi");
    long (*bitmap)(HANDLE, int, int, int, DWORD, HANDLE*) = GetProcAddress(ux, "GetThemeBitmap");
    long (*close)(HANDLE) = GetProcAddress(ux, "CloseThemeData");
    if (!open || !bitmap || !close) return;
    static const struct { const WORD* name; DWORD part, slot, count; } families[] = {
        {L"Button", 2, 0, 2}, {L"Button", 3, 2, 2},
        {L"DarkMode_DarkTheme::Button", 2, 4, 2}, {L"DarkMode_DarkTheme::Button", 3, 6, 2},
        {L"ScrollBar", 1, 8, 3}, {L"DarkMode_DarkTheme::ScrollBar", 1, 12, 3},
        {L"Window", 15, 16, 4}, {L"Window", 17, 20, 4}, {L"Window", 18, 24, 4},
        {L"Window", 21, 28, 4}, {L"Window", 23, 32, 4},
        {L"Menu", 16, 36, 2}, {L"DarkMode::Menu", 16, 40, 2},
    };
    for (unsigned i = 0; i < sizeof(families)/sizeof(families[0]); ++i) {
        HANDLE theme = open(0, families[i].name, 96);
        if (!theme) continue;
        for (DWORD scale = 0; scale < families[i].count; ++scale) {
            DWORD slot = families[i].slot + scale;
            if (published & (1ull << slot)) continue;
            HANDLE image = 0;
            if (bitmap(theme, families[i].part, 1, 3 + scale, 1, &image) || !image) continue;
            if (!set(0x10002, slot, image, 0)) test_fail("nttheme: theme resource rejected\n", 1);
            published |= 1ull << slot;
        }
        close(theme);
    }
}

void mainCRTStartup(void) {
    const char* arg = GetCommandLineA();
    BOOL quoted = 0;
    while (*arg && (quoted || (*arg != ' ' && *arg != '\t'))) {
        if (*arg++ == '"') quoted = !quoted;
    }
    while (*arg == ' ' || *arg == '\t') ++arg;
    for (int i = 0; i < COMMAND_COUNT; ++i) {
        if (!lstrcmpA(arg, commands[i].arg)) {
            HANDLE event = OpenEventA(2, 0, commands[i].event);
            ExitProcess(!event || !SetEvent(event));
        }
    }
    if (*arg) test_fail("usage: nttheme [--stop|--classic|--aero|--reload|--light|--dark|--high-contrast]\n", 1);
    Parameters set_mode = GetProcAddress(LoadLibraryExW(L"win32u.dll", 0, 0x800), "NtUserSystemParametersInfo");
    if (!set_mode) test_fail("nttheme: missing system parameters entry\n", 1);
    HANDLE section = publish(set_mode);
    HANDLE requests[COMMAND_COUNT + 1];
    for (int i = 0; i < COMMAND_COUNT; ++i) {
        requests[i] = CreateEventA(0, 0, 0, commands[i].event);
        if (!requests[i]) test_fail("nttheme: control event failed\n", 1);
    }
    BOOL (*deactivate)(void) = GetProcAddress(GetModuleHandleA("user32.dll"), "UnregisterUserApiHook");
    if (!deactivate) test_fail("nttheme: missing hook removal\n", 1);
    HANDLE root = 0;
    HANDLE changed = requests[COMMAND_COUNT] = CreateEventA(0, 0, 0, 0);
    BOOL watching = !RegOpenCurrentUser(16, &root) && watch(root, changed);
    DWORD observed = registry_mode();
    DWORD mode = startup_mode(observed);
    DWORD accent = immersive_accent(mode);
    activate();
    if (!set_mode(0x10000, mode, 0, 0)) test_fail("nttheme: color mode failed\n", 1);
    if (!set_mode(0x10001, accent, 0, 0)) test_fail("nttheme: accent failed\n", 1);
    if (mode != CONTRAST) publish_images(set_mode);
    test_out("Aero ready\n");
    for (;;) {
        DWORD count = COMMAND_COUNT + watching;
        DWORD command = WaitForMultipleObjects(count, requests, 0, INFINITE);
        if (command >= count) fail("nttheme: wait", command);
        if (command == STOP || command == CLASSIC) {
            if (!deactivate()) test_fail("nttheme: deactivation failed\n", 1);
            if (command == STOP) break;
            test_out("Classic ready\n");
        } else if (command == AERO) {
            activate();
            if (mode != CONTRAST) publish_images(set_mode);
            test_out("Aero ready\n");
        } else {
            BOOL apply = 1;
            if (command == COMMAND_COUNT || command == RELOAD) {
                if (command == COMMAND_COUNT) watching = watch(root, changed);
                DWORD profile = registry_mode();
                apply = command == RELOAD || profile != observed;
                if (apply) mode = profile;
                observed = profile;
            } else {
                mode = command == SET_LIGHT ? LIGHT : command == SET_DARK ? DARK : CONTRAST;
            }
            DWORD next = immersive_accent(mode);
            if (accent != next) {
                if (!set_mode(0x10001, next, 0, 0)) test_fail("nttheme: accent failed\n", 1);
                accent = next;
                if (!apply) test_out("Accent ready\n");
            }
            if (!apply) continue;
            if (!set_mode(0x10000, mode, 0, 0)) test_fail("nttheme: color mode failed\n", 1);
            if (mode != CONTRAST) publish_images(set_mode);
            test_out(mode == CONTRAST ? "High contrast ready\n" :
                     mode == DARK || mode == DARK_APPS ? "Dark ready\n" : "Light ready\n");
        }
    }
    if (root) RegCloseKey(root);
    if (changed) CloseHandle(changed);
    CloseHandle(section);
    ExitProcess(0);
}
