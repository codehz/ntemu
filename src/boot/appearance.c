// The login client samples user preferences for USER and caption glyphs for
// the optional compositor. UXInit owns the visual style and its sections.
#include "../common/theme_image.hpp"

typedef unsigned long DWORD;
typedef void* HANDLE;
typedef int BOOL;
typedef unsigned long long ULONG_PTR;
typedef unsigned short WORD;
typedef unsigned char BYTE;

#define INFINITE ((DWORD)-1)

#define API __declspec(dllimport)
API BOOL ImpersonateLoggedOnUser(HANDLE);
API BOOL RevertToSelf(void);
API __declspec(noreturn) void ExitProcess(DWORD);
API DWORD GetEnvironmentVariableW(const WORD*, WORD*, DWORD);
API DWORD WaitForMultipleObjects(DWORD, const HANDLE*, BOOL, DWORD);
API HANDLE OpenEventW(DWORD, BOOL, const WORD*);
API DWORD GetLastError(void);
API HANDLE CreateEventA(void*, BOOL, BOOL, const char*);
API BOOL CloseHandle(HANDLE);
API HANDLE GetModuleHandleA(const char*);
API void* GetProcAddress(HANDLE, const char*);
API HANDLE LoadLibraryExW(const WORD*, HANDLE, DWORD);
API BOOL FreeLibrary(HANDLE);
API int lstrcmpW(const WORD*, const WORD*);
API long RegOpenCurrentUser(DWORD, HANDLE*);
API long RegOpenKeyExW(HANDLE, const WORD*, DWORD, DWORD, HANDLE*);
API long RegQueryValueExW(HANDLE, const WORD*, DWORD*, DWORD*, BYTE*, DWORD*);
API long RegNotifyChangeKeyValue(HANDLE, BOOL, DWORD, HANDLE, BOOL);
API long RegCloseKey(HANDLE);
DWORD unload_profile(HANDLE user);

static HANDLE root, changed;
static DWORD observed, mode, accent;

enum { LIGHT, DARK, CONTRAST, LIGHT_APPS, DARK_APPS };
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
    if (RegOpenKeyExW(root, L"Software\\Microsoft\\Windows\\DWM", 0, 1, &key)) return 0xffffffff;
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
    if (RegOpenKeyExW(root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent", 0, 1, &key))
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
    if (color == 0xffffffff || RegOpenKeyExW(root, L"Software\\Microsoft\\Windows\\DWM", 0, 1, &key)) return color;
    DWORD value, type, size = sizeof(value);
    if (!RegQueryValueExW(key, L"ColorPrevalence", 0, &type, (BYTE*)&value, &size) &&
        type == 4 && size == sizeof(value) && value) color |= 0x1000000;
    RegCloseKey(key);
    return color;
}

static DWORD registry_mode(void) {
    HANDLE key;
    if (!RegOpenKeyExW(root, contrast, 0, 1, &key)) {
        BOOL enabled = high_contrast(key);
        RegCloseKey(key);
        if (enabled) return CONTRAST;
    }
    if (RegOpenKeyExW(root, personalize, 0, 1, &key)) return LIGHT;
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

typedef BOOL (*Parameters)(DWORD, DWORD, void*, ULONG_PTR);

static Parameters set_mode;

static void publish_caption(HANDLE ux, HANDLE theme, HANDLE resources) {
    long (*stream)(HANDLE, int, int, int, const void**, unsigned*, HANDLE) = GetProcAddress(ux, "GetThemeStream");
    long (*rect)(HANDLE, int, int, int, void*) = GetProcAddress(ux, "GetThemeRect");
    CaptionAtlas atlas;
    if (!stream || !rect || stream(theme, 0, 0, 213, &atlas.png, &atlas.bytes, resources)) return;
    // uDWM CreateGlyphsFromAtlas, in DFCS close/minimize/maximize/restore order.
    static const int parts[] = {11, 23, 19, 27};
    for (int dark = 0; dark < 2; ++dark)
        for (int dpi = 0; dpi < 4; ++dpi)
            for (int i = 0; i < 4; ++i)
                if (rect(theme, parts[i] + dark*53 + dpi, 0, 8002, &atlas.rect[dark][dpi][i])) return;
    set_mode(0x10004, sizeof(atlas), &atlas, 0);
}

static void publish_frame(void) {
    static BOOL checked;
    if (checked) return;
    checked = 1;
    WORD frame[16];
    DWORD n = GetEnvironmentVariableW(L"NTEMU_FRAME", frame, 16);
    if (!n || n >= 16 || lstrcmpW(frame, L"composited")) return;
    HANDLE ux = GetModuleHandleA("uxtheme.dll");
    HANDLE (*open)(HANDLE, const WORD*, DWORD) = GetProcAddress(ux, "OpenThemeDataForDpi");
    long (*close)(HANDLE) = GetProcAddress(ux, "CloseThemeData");
    long (*name)(WORD*, int, WORD*, int, WORD*, int) = GetProcAddress(ux, "GetCurrentThemeName");
    WORD path[260];
    if (!open || !close || !name || name(path, 260, 0, 0, 0, 0)) return;
    HANDLE theme = open(0, L"DWMWindow", 96);
    if (!theme) return;
    // GetThemeStream resolves the resource relative to the same data-file
    // layout used by UXInit, not the virtual addresses of a loaded image.
    HANDLE resources = LoadLibraryExW(path, 0, 2); // LOAD_LIBRARY_AS_DATAFILE
    if (resources) {
        publish_caption(ux, theme, resources);
        FreeLibrary(resources);
    }
    close(theme);
}

// Called under the interactive token, before the desktop is admitted.
void init_appearance(void) {
    set_mode = GetProcAddress(GetModuleHandleA("win32u.dll"), "NtUserSystemParametersInfo");
    if (!set_mode || RegOpenCurrentUser(0x20019, &root)) return;
    changed = CreateEventA(0, 0, 0, 0);
    if (!watch(root, changed)) {
        if (changed) CloseHandle(changed);
        changed = 0;
    }
    observed = registry_mode();
    mode = startup_mode(observed);
    accent = accent_settings(mode);
    set_mode(0x10000, mode, 0, 0);
    set_mode(0x10001, accent, 0, 0);
    if (mode != CONTRAST) publish_frame();
}

// The login process returns this status to the Runtime via ExitProcess.
// Keep waiting for logoff even if appearance notifications are unavailable.
DWORD wait_for_logoff(HANDLE user) {
    HANDLE events[] = {OpenEventW(0x100000, 0, L"Global\\NtemuLogoff"), changed};
    DWORD error = events[0] ? 0 : GetLastError();
    DWORD count = changed ? 2 : 1;
    while (events[0]) {
        DWORD index = WaitForMultipleObjects(count, events, 0, INFINITE);
        if (!index) break;
        if (index != 1) {
            error = GetLastError();
            break;
        }
        if (!ImpersonateLoggedOnUser(user)) {
            count = 1;
            continue;
        }
        BOOL watching = watch(root, changed);
        DWORD profile = registry_mode();
        if (profile != observed) mode = observed = profile;
        DWORD next = accent_settings(mode);
        if (accent != next) {
            set_mode(0x10001, next, 0, 0);
            accent = next;
        }
        set_mode(0x10000, mode, 0, 0);
        if (mode != CONTRAST) publish_frame();
        if (!RevertToSelf()) ExitProcess(1);
        if (!watching) count = 1;
    }
    if (events[0]) CloseHandle(events[0]);
    DWORD closed = root ? RegCloseKey(root) : 0;
    if (changed) CloseHandle(changed);
    // A broken wait is not permission to unload under active clients.
    if (error) return error;
    DWORD status = unload_profile(user);
    return status ? status : closed;
}
