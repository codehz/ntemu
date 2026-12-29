// Session Aero publisher. Retain the atlas across classic intervals so
// existing clients can release their old theme handles asynchronously.
#include "../common/theme_image.hpp"

typedef unsigned long DWORD;
typedef void* HANDLE;
typedef int BOOL;
typedef unsigned long long ULONG_PTR;
typedef unsigned short WORD;
typedef unsigned char BYTE;

#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define INFINITE ((DWORD)-1)
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define STD_ERROR_HANDLE ((DWORD)-12)

#define API __declspec(dllimport)
API HANDLE GetStdHandle(DWORD);
API BOOL WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
API __declspec(noreturn) void ExitProcess(DWORD);
API BOOL CloseHandle(HANDLE);
API DWORD GetEnvironmentVariableW(const WORD*, WORD*, DWORD);
API DWORD WaitForMultipleObjects(DWORD, HANDLE*, BOOL, DWORD);
API HANDLE CreateEventA(void*, BOOL, BOOL, const char*);
API HANDLE GetModuleHandleA(const char*);
API void* GetProcAddress(HANDLE, const char*);
API HANDLE LoadLibraryExW(const WORD*, HANDLE, DWORD);
API HANDLE CreateFileW(const WORD*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
API void* MapViewOfFile(HANDLE, DWORD, DWORD, DWORD, ULONG_PTR);
API BOOL UnmapViewOfFile(void*);
API DWORD NtCreateSection(HANDLE*, DWORD, void*, ULONG_PTR*, DWORD, DWORD, HANDLE);
API DWORD GetCurrentProcessId(void);
API BOOL ProcessIdToSessionId(DWORD, DWORD*);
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
static HANDLE resources;
enum { STOP, CLASSIC, AERO, RELOAD, SET_LIGHT, SET_DARK, SET_CONTRAST, COMMAND_COUNT };
static const char* const events[COMMAND_COUNT] = {
    [STOP] = "Local\\ntemu.theme.stop",
    [CLASSIC] = "Local\\ntemu.theme.classic",
    [AERO] = "Local\\ntemu.theme.aero",
    [RELOAD] = "Local\\ntemu.theme.reload",
    [SET_LIGHT] = "Local\\ntemu.theme.light",
    [SET_DARK] = "Local\\ntemu.theme.dark",
    [SET_CONTRAST] = "Local\\ntemu.theme.high-contrast",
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

// AccentPalette also colors controls. Only DWM ColorPrevalence opts the
// active frame into an opaque accent stroke.
static DWORD accent_settings(DWORD mode) {
    DWORD color = immersive_accent(mode);
    HANDLE key;
    if (color == 0xffffffff || RegOpenKeyExW(HKCU, L"Software\\Microsoft\\Windows\\DWM", 0, 1, &key)) return color;
    DWORD value, type, size = sizeof(value);
    if (!RegQueryValueExW(key, L"ColorPrevalence", 0, &type, (BYTE*)&value, &size) &&
        type == 4 && size == sizeof(value) && value) color |= 0x1000000;
    RegCloseKey(key);
    return color;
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

static void diagnostic(const char* text) {
    DWORD length = 0, written;
    while (text[length]) ++length;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), text, length, &written, 0);
}

static void fatal(const char* message) {
    diagnostic(message);
    ExitProcess(1);
}

static void fail(const char* what, DWORD status) {
    char code[] = " 0x00000000\n";
    for (int i = 10; i >= 3; --i, status >>= 4) code[i] = "0123456789abcdef"[status & 15];
    diagnostic(what);
    fatal(code);
}

typedef BOOL (*Parameters)(DWORD, DWORD, void*, ULONG_PTR);

static HANDLE publish(Parameters set) {
    // The server currently runs desktop applications in Console (1).
    DWORD id;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &id) || id != 1)
        fatal("theme host requires console session 1\n");
    BYTE* ux = LoadLibraryExW(L"uxtheme.dll", 0, 0x800);
    if (!ux || *(DWORD*)(ux + *(DWORD*)(ux + 60) + 8) != 0x2bcdff75)
        fatal("theme host requires x64 UxTheme 10.0.26100.9444\n");
    LoadTheme load = (LoadTheme)GetProcAddress(ux, (const char*)92);
    HANDLE file = CreateFileW(path, 0x80000000, 1, 0, 3, 0, 0);
    resources = LoadLibraryExW(path, 0, 0x22); // data file + image resource
    if (!load || file == INVALID_HANDLE_VALUE || !resources)
        fatal("theme host: missing Aero resources or loader\n");
    HANDLE data, session, images;
    if (!set(0x10003, 1, 0, 0)) fatal("theme host: cannot request DPI resources\n");
    long hr = load(file, resources, path, L"NormalColor", L"NormalSize", &data, names.data, 260,
                   &session, names.session, 260, 0, &images, 0, 1);
    set(0x10003, 0, 0, 0);
    if (hr < 0) fail("Aero load (check msstyles and matching MUI)", hr);
    DWORD* header = MapViewOfFile(session, 2, 0, 0, 0);
    if (!header || !(header[0] & 1) || !header[2] || !names.data[0] || !names.session[0])
        fatal("theme host: incomplete theme sections\n");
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
    if (!view) fatal("ThemeSection map failed\n");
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
    if (!reg || !reg(&hook)) fatal("theme host: USER hook failed\n");
}

// Aero SBP_ARROWBTN has a prefix selected by MINSIZE, then larger
// images gated by MINDPI. LoadTheme compacts MINDPI independently of
// IMAGEFILE: its first entry belongs to the first DPI-gated image.
static void arrow_rules(HANDLE ux, HANDLE theme, ThemeSizeRule* rules) {
    long (*integer)(HANDLE, int, int, int, int*) = GetProcAddress(ux, "GetThemeInt");
    long (*enumeration)(HANDLE, int, int, int, int*) = GetProcAddress(ux, "GetThemeEnumValue");
    long (*position)(HANDLE, int, int, int, int*) = GetProcAddress(ux, "GetThemePosition");
    int type, states;
    if (!integer || !enumeration || !position || enumeration(theme, 1, 1, 4013, &type) || type != 1 ||
        integer(theme, 1, 1, 2401, &states) || states <= 0) return;
    static const int sizes[] = {3404, 3405, 3406, 3407, 3408, 3410, 3411};
    static const int dpis[] = {2420, 2421, 2422, 2423, 2424, 2433, 2434};
    unsigned gated = 0;
    for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); ++i) {
        int size[2], dpi;
        if (!position(theme, 1, 1, sizes[i], size)) {
            rules[i] = (ThemeSizeRule){states, size[0], size[1], 0};
        } else if (!integer(theme, 1, 1, dpis[gated++], &dpi)) {
            rules[i] = (ThemeSizeRule){states, 0, 0, dpi};
        }
    }
}

static void publish_caption(Parameters set, HANDLE ux, HANDLE theme) {
    long (*stream)(HANDLE, int, int, int, const void**, unsigned*, HANDLE) = GetProcAddress(ux, "GetThemeStream");
    long (*rect)(HANDLE, int, int, int, void*) = GetProcAddress(ux, "GetThemeRect");
    CaptionAtlas atlas;
    if (!stream || !rect || stream(theme, 0, 0, 213, &atlas.png, &atlas.bytes, resources)) {
        diagnostic("theme host: DWMWindow stream unavailable\n");
        return;
    }
    // uDWM CreateGlyphsFromAtlas, in DFCS close/minimize/maximize/restore order.
    static const int parts[] = {11, 23, 19, 27};
    for (int dark = 0; dark < 2; ++dark)
        for (int dpi = 0; dpi < 4; ++dpi)
            for (int i = 0; i < 4; ++i)
                if (rect(theme, parts[i] + dark*53 + dpi, 0, 8002, &atlas.rect[dark][dpi][i])) {
                    diagnostic("theme host: DWMWindow glyph rectangle unavailable\n");
                    return;
                }
    if (!set(0x10004, sizeof(atlas), &atlas, 0)) diagnostic("theme host: DWMWindow atlas unavailable\n");
}

// The pinned UxTheme exposes seven image properties per family. Holes
// are legal: keep the slot stable even when the resource is absent.
static void publish_images(Parameters set) {
    static const DWORD properties[] = {3, 4, 5, 6, 7, 22, 23};
    HANDLE ux = GetModuleHandleA("uxtheme.dll");
    HANDLE (*open)(HANDLE, const WORD*, DWORD) = GetProcAddress(ux, "OpenThemeDataForDpi");
    long (*bitmap)(HANDLE, int, int, int, DWORD, HANDLE*) = GetProcAddress(ux, "GetThemeBitmap");
    long (*close)(HANDLE) = GetProcAddress(ux, "CloseThemeData");
    if (!open || !bitmap || !close) return;
    static BOOL caption_checked;
    if (!caption_checked) {
        caption_checked = 1;
        WORD frame[16];
        DWORD n = GetEnvironmentVariableW(L"NTEMU_FRAME", frame, 16);
        if (n && n < 16 && !lstrcmpW(frame, L"composited")) {
            HANDLE theme = open(0, L"DWMWindow", 96);
            if (theme) {
                publish_caption(set, ux, theme);
                close(theme);
            }
        }
    }
    static const struct { const WORD* name; DWORD part; } families[] = {
        {L"Button", 2}, {L"Button", 3},
        {L"DarkMode_DarkTheme::Button", 2}, {L"DarkMode_DarkTheme::Button", 3},
        {L"Menu", 11}, {L"DarkMode::Menu", 11}, // MENU_POPUPCHECK: checkmarks and radio bullets
        {L"ScrollBar", 1}, {L"DarkMode_DarkTheme::ScrollBar", 1},
        {L"Window", 15}, {L"Window", 17}, {L"Window", 18}, {L"Window", 21}, {L"Window", 23},
        {L"Menu", 16}, {L"DarkMode::Menu", 16},
        {L"ScrollBar", 2}, {L"ScrollBar", 3},
        {L"DarkMode_DarkTheme::ScrollBar", 2}, {L"DarkMode_DarkTheme::ScrollBar", 3},
    };
    enum { slots = sizeof(properties)/sizeof(properties[0]) };
    static const struct { const WORD* name; DWORD part; } grids[] = {
        {L"Menu", 10}, {L"DarkMode::Menu", 10}, {L"Menu", 8},
    };
    static BYTE published[sizeof(families)/sizeof(families[0])][slots];
    for (unsigned i = 0; i < sizeof(families)/sizeof(families[0]); ++i) {
        HANDLE theme = open(0, families[i].name, 96);
        if (!theme) continue;
        ThemeSizeRule rules[slots] = {0};
        if (families[i].part == 1) arrow_rules(ux, theme, rules);
        for (DWORD scale = 0; scale < slots; ++scale) {
            if (published[i][scale]) continue;
            HANDLE image = 0;
            if (bitmap(theme, families[i].part, 1, properties[scale], 1, &image) || !image) continue;
            ULONG_PTR rule = rules[scale].states ? (ULONG_PTR)&rules[scale] : 0;
            if (!set(0x10002, i*slots + scale, image, rule)) fatal("theme host: theme resource rejected\n");
            published[i][scale] = 1;
        }
        close(theme);
    }
    // These grids only have one IMAGEFILE. Scale their destination margins,
    // not the source atlas or the one-device-pixel separator.
    for (unsigned i = 0; i < sizeof(grids)/sizeof(grids[0]); ++i) {
        HANDLE theme = open(0, grids[i].name, 96), image = 0;
        if (!theme) continue;
        DWORD slot = sizeof(families)/sizeof(families[0]) * slots + i;
        if (!bitmap(theme, grids[i].part, 1, 2, 1, &image) && image && !set(0x10002, slot, image, 0))
            fatal("theme host: menu grid rejected\n");
        close(theme);
    }
}

void mainCRTStartup(void) {
    Parameters set_mode = GetProcAddress(LoadLibraryExW(L"win32u.dll", 0, 0x800), "NtUserSystemParametersInfo");
    if (!set_mode) fatal("theme host: missing system parameters entry\n");
    HANDLE section = publish(set_mode);
    HANDLE requests[COMMAND_COUNT + 1];
    for (int i = 0; i < COMMAND_COUNT; ++i) {
        requests[i] = CreateEventA(0, 0, 0, events[i]);
        if (!requests[i]) fatal("theme host: control event failed\n");
    }
    BOOL (*deactivate)(void) = GetProcAddress(GetModuleHandleA("user32.dll"), "UnregisterUserApiHook");
    if (!deactivate) fatal("theme host: missing hook removal\n");
    HANDLE root = 0;
    HANDLE changed = requests[COMMAND_COUNT] = CreateEventA(0, 0, 0, 0);
    BOOL watching = !RegOpenCurrentUser(16, &root) && watch(root, changed);
    DWORD observed = registry_mode();
    DWORD mode = startup_mode(observed);
    DWORD accent = accent_settings(mode);
    activate();
    if (!set_mode(0x10000, mode, 0, 0)) fatal("theme host: color mode failed\n");
    if (!set_mode(0x10001, accent, 0, 0)) fatal("theme host: accent failed\n");
    if (mode != CONTRAST) publish_images(set_mode);

    // The server closes its end of the readiness pipe after this byte.
    DWORD written;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "R", 1, &written, 0) || written != 1)
        fatal("theme host: readiness signal failed\n");

    for (;;) {
        DWORD count = COMMAND_COUNT + watching;
        DWORD command = WaitForMultipleObjects(count, requests, 0, INFINITE);
        if (command >= count) fail("theme host: wait", command);
        if (command == STOP || command == CLASSIC) {
            if (!deactivate()) fatal("theme host: deactivation failed\n");
            if (command == STOP) break;
        } else if (command == AERO) {
            activate();
            if (mode != CONTRAST) publish_images(set_mode);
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
            DWORD next = accent_settings(mode);
            if (accent != next) {
                if (!set_mode(0x10001, next, 0, 0)) fatal("theme host: accent failed\n");
                accent = next;
            }
            if (!apply) continue;
            if (!set_mode(0x10000, mode, 0, 0)) fatal("theme host: color mode failed\n");
            if (mode != CONTRAST) publish_images(set_mode);
        }
    }
    if (root) RegCloseKey(root);
    if (changed) CloseHandle(changed);
    CloseHandle(section);
    ExitProcess(0);
}
