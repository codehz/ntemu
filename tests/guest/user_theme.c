#include "user_window.h"

typedef struct {
    DWORD size;
    int width, height;
    WORD planes, bpp;
    DWORD compression, image_size;
    int xppm, yppm;
    DWORD used, important;
} Info;

typedef struct { int left, top, right, bottom; } Bounds;

#define API __declspec(dllimport)
API char* GetCommandLineA(void);
API int lstrcmpA(const char*, const char*);
API int lstrcmpiW(const WORD*, const WORD*);
API BOOL IsThemeActive(void);
API BOOL IsAppThemed(void);
API long GetCurrentThemeName(WORD*, int, WORD*, int, WORD*, int);
API HANDLE OpenThemeData(HANDLE, const WORD*);
API HANDLE OpenThemeDataForDpi(HANDLE, const WORD*, DWORD);
API long GetThemeBitmap(HANDLE, int, int, int, DWORD, HANDLE*);
API BOOL IsThemePartDefined(HANDLE, int, int);
API long GetThemeColor(HANDLE, int, int, int, DWORD*);
API long GetThemeEnumValue(HANDLE, int, int, int, int*);
API long DrawThemeBackground(HANDLE, HANDLE, int, int, const Bounds*, const Bounds*);
API long CloseThemeData(HANDLE);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateDIBSection(HANDLE, const Info*, unsigned, void**, HANDLE, DWORD);
API int GetDIBits(HANDLE, HANDLE, unsigned, unsigned, void*, Info*, unsigned);
API HANDLE SelectObject(HANDLE, HANDLE);
API BOOL GdiFlush(void);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API DWORD GetSysColor(int);
API HANDLE GetSysColorBrush(int);
API BOOL SystemParametersInfoW(unsigned, unsigned, void*, unsigned);
API int FillRect(HANDLE, const Bounds*, HANDLE);
API BOOL DrawStateW(HANDLE, HANDLE, void*, LONG_PTR, ULONG_PTR, int, int, int, int, unsigned);

#include "user_theme_audit.h"

enum { BP_PUSHBUTTON = 1, TMT_TEXTCOLOR = 3803, TMT_BGTYPE = 4001,
       BT_IMAGEFILE = 0, WIDTH = 80, HEIGHT = 24 };

static HANDLE open_button(void) {
    WORD path[260], color[64], size[64];
    CHECK(IsThemeActive());
    CHECK(IsAppThemed());
    CHECK(GetCurrentThemeName(path, 260, color, 64, size, 64) == 0);
    const WORD* file = path;
    for (const WORD* p = path; *p; ++p)
        if (*p == '\\' || *p == '/') file = p + 1;
    CHECK(!lstrcmpiW(file, L"Aero.msstyles"));
    CHECK(!lstrcmpiW(color, L"NormalColor") && !lstrcmpiW(size, L"NormalSize"));
    HANDLE theme = OpenThemeData(0, L"Button");
    CHECK(theme);
    int type = -1;
    CHECK(GetThemeEnumValue(theme, BP_PUSHBUTTON, 1, TMT_BGTYPE, &type) == 0);
    CHECK(type == BT_IMAGEFILE);
    CHECK(IsThemePartDefined(theme, BP_PUSHBUTTON, 0));
    return theme;
}

static ULONG_PTR digest(const DWORD* pixels, int state) {
    const BYTE* bytes = (const BYTE*)pixels;
    ULONG_PTR hash = 14695981039346656037ULL;
    for (unsigned i = 0; i < WIDTH * HEIGHT * sizeof(DWORD); ++i)
        hash = (hash ^ bytes[i]) * 1099511628211ULL;
    char line[] = "state=0 fnv1a64=0000000000000000\n";
    line[6] = '0' + state;
    for (int i = 0; i < 16; ++i)
        line[16 + i] = "0123456789abcdef"[(hash >> (60 - 4 * i)) & 15];
    test_out(line);
    return hash;
}

static void draw_button_states(HANDLE theme, BOOL dark) {
    const Info info = {sizeof(Info), WIDTH, -HEIGHT, 1, 32, 0, 0, 0, 0, 0, 0};
    const Bounds rect = {0, 0, WIDTH, HEIGHT};
    HANDLE dc = CreateCompatibleDC(0);
    CHECK(dc);
    void* bits = 0;
    HANDLE bitmap = CreateDIBSection(dc, &info, 0, &bits, 0, 0);
    CHECK(bitmap && bits);
    HANDLE old = SelectObject(dc, bitmap);
    CHECK(old);
    DWORD* pixels = bits;
    ULONG_PTR hashes[5];
    // PBS_NORMAL, HOT, PRESSED, DISABLED, DEFAULTED.
    for (int state = 1; state <= 5; ++state) {
        DWORD text = 0xffffffff;
        CHECK(GetThemeColor(theme, BP_PUSHBUTTON, state, TMT_TEXTCOLOR, &text) == 0);
        CHECK(text <= 0xffffff);
        for (int i = 0; i < WIDTH * HEIGHT; ++i) pixels[i] = 0xffd0d0d0;
        CHECK(DrawThemeBackground(theme, dc, BP_PUSHBUTTON, state, &rect, 0) == 0);
        CHECK(GdiFlush());
        hashes[state - 1] = digest(pixels, state);
        DWORD center = pixels[HEIGHT / 2 * WIDTH + WIDTH / 2] & 0xffffff;
        CHECK(center != 0xd0d0d0);
        if (dark && state == 1) CHECK((center & 0x808080) == 0 && (text & 0x808080) == 0x808080);
        CHECK((pixels[WIDTH / 2] & 0xffffff) != center);
    }
    CHECK(hashes[0] != hashes[1] && hashes[1] != hashes[2] && hashes[0] != hashes[2]);
    CHECK(SelectObject(dc, old) == bitmap);
    CHECK(DeleteObject(bitmap) && DeleteDC(dc));
}

static void draw_buttons(HANDLE theme) { draw_button_states(theme, 0); }

typedef struct { HANDLE hwnd; DWORD msg; ULONG_PTR wp; LONG_PTR lp; DWORD time; long x, y; DWORD extra; } MSG;
API BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
API LONG_PTR DispatchMessageW(const MSG*);
API LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API void InitCommonControls(void);
API HANDLE SetThreadDpiAwarenessContext(HANDLE);
API DWORD GetDpiForSystem(void);
API DWORD GetDpiForWindow(HANDLE);
API BOOL SetWindowPos(HANDLE, HANDLE, int, int, int, int, unsigned);
API BOOL EnableWindow(HANDLE, BOOL);
API int GetWindowLongW(HANDLE, int);
API int SetWindowLongW(HANDLE, int, int);
API HANDLE BeginPaint(HANDLE, void*);
API BOOL EndPaint(HANDLE, const void*);
API BOOL InvalidateRect(HANDLE, const Bounds*, BOOL);
API HANDLE GetWindowDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API DWORD GetPixel(HANDLE, int, int);
API long DwmSetWindowAttribute(HANDLE, DWORD, const void*, DWORD);
API long DwmGetWindowAttribute(HANDLE, DWORD, void*, DWORD);

API DWORD RegCreateKeyExW(HANDLE, const WORD*, DWORD, WORD*, DWORD, DWORD, void*, HANDLE*, DWORD*);
API DWORD RegSetValueExW(HANDLE, const WORD*, DWORD, DWORD, const void*, DWORD);
API DWORD RegCloseKey(HANDLE);

// Only run in a private test instance. Refresh the DLL's own cached preference.
static void app_preference(void) {
    HANDLE ux = GetModuleHandleA("uxtheme.dll"), key;
    void (*refresh)(void) = GetProcAddress(ux, (const char*)104);
    BYTE (*should_dark)(void) = GetProcAddress(ux, (const char*)132);
    BYTE (*allowed)(void) = GetProcAddress(ux, (const char*)139);
    unsigned (*prefer)(unsigned) = GetProcAddress(ux, (const char*)135);
    CHECK(refresh && should_dark && allowed && prefer);
    CHECK(!RegCreateKeyExW((HANDLE)(long long)-2147483647,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0, 0, 0, 2, 0, &key, 0));
    for (DWORD light = 0; light <= 1; ++light) {
        CHECK(!RegSetValueExW(key, L"AppsUseLightTheme", 0, 4, &light, sizeof(light)));
        refresh();
        CHECK(!allowed() && !!should_dark() == !light);
        CHECK(prefer(1) == 0 && allowed() && !!should_dark() == !light);
        CHECK(prefer(0) == 1 && GetSysColor(5) == 0xffffff && GetSysColor(8) == 0);
    }
    CHECK(!RegCloseKey(key));
    test_out("app preference ok\n");
    ExitProcess(0);
}

static BOOL dark_attribute(HANDLE hwnd) {
    BOOL enabled = -1;
    CHECK(DwmGetWindowAttribute(hwnd, 20, &enabled, sizeof(enabled)) == 0);
    return enabled;
}

static void dark_caption(HANDLE hwnd, BOOL enabled) {
    CHECK(DwmSetWindowAttribute(hwnd, 20, &enabled, sizeof(enabled)) == 0);
    CHECK(dark_attribute(hwnd) == enabled);
}

// Inspect a PMv2 window, not an upscaled 96-DPI client. A procedural
// rectangle would have solid corners and would grow past 20px at 300%.
static void caption_pixels(BOOL dark) {
    CHECK(SetThreadDpiAwarenessContext((HANDLE)-4));
    register_class(L"CaptionPixels", DefWindowProcW);
    int dpi = GetDpiForSystem();
    int border = 3 + (dpi+48)/96 + (4*dpi+48)/96, button = (46*dpi+48)/96;
    int width = 480*dpi/96, height = 200*dpi/96;
    HANDLE hwnd = CreateWindowExW(0, L"CaptionPixels", L"", 0x10cf0000, 0, 0, width, height, 0, 0, instance, 0);
    CHECK(hwnd && GetDpiForWindow(hwnd) == (DWORD)dpi);
    CHECK(!dark_attribute(hwnd));
    HANDLE other = create_window(L"CaptionPixels", L"", 0);
    dark_caption(hwnd, 1);
    CHECK(!dark_attribute(other));
    CHECK(DwmSetWindowAttribute(hwnd, 20, &dark, 1) < 0 && dark_attribute(hwnd));
    HANDLE dc = GetWindowDC(hwnd);
    CHECK(dc && DefWindowProcW(hwnd, 0x86, 1, 0));
    int face = dark ? 32 : 243;
    int end = width-border-button, start = end-button;
    int left = end, right = start, top = height, bottom = 0;
    for (int y = 1; y < border+(22*dpi+48)/96+1; ++y) {
        for (int x = start; x < end; ++x) {
            int v = GetPixel(dc, x, y) & 255;
            if (dark ? v < face+5 : v > face-5) continue;
            if (x < left) left = x;
            if (x > right) right = x;
            if (y < top) top = y;
            if (y > bottom) bottom = y;
        }
    }
    int side = dpi >= 192 ? 20 : dpi >= 144 ? 15 : dpi >= 120 ? 12 : 10;
    CHECK(right-left+1 == side && bottom-top+1 == side);
    if (dpi >= 192) {
        int corner = GetPixel(dc, left, top) & 255;
        CHECK(dark ? (corner > 32 && corner < 50) : (corner > 220 && corner < 243));
        CHECK(GetPixel(dc, left+5, top) == (dark ? 0xffffff : 0));
    }
    CHECK(DefWindowProcW(hwnd, 0x86, 0, 0));
    int faded = GetPixel(dc, left+5, top) & 255;
    if (dpi >= 192) CHECK(dark ? (faded == 121) : (faded == 146));

    // A modal owner is disabled, not its individual caption commands.
    CHECK(!EnableWindow(hwnd, 0));
    CHECK(DefWindowProcW(hwnd, 0x86, 0, 0));
    CHECK((GetPixel(dc, left+5, top) & 255) == faded);
    CHECK(EnableWindow(hwnd, 1));
    if (dpi >= 192) {
        int style = GetWindowLongW(hwnd, -16);
        CHECK(SetWindowLongW(hwnd, -16, style & ~0x10000) == style); // no WS_MAXIMIZEBOX
        CHECK(DefWindowProcW(hwnd, 0x86, 0, 0));
        int disabled = GetPixel(dc, left+5, top) & 255;
        CHECK(dark ? (face < disabled && disabled < faded) : (faded < disabled && disabled < face));
    }
    dark_caption(hwnd, 0);
    CHECK(DefWindowProcW(hwnd, 0x86, 1, 0));
    CHECK(GetPixel(dc, width/2, border+2) == 0xf3f3f3);
    CHECK(DestroyWindow(other));
    CHECK(ReleaseDC(hwnd, dc) && DestroyWindow(hwnd));
    test_out("caption pixels ok\n");
    ExitProcess(0);
}

static LONG_PTR __stdcall dpi_proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0x2e0) {
        DWORD dpi = GetDpiForWindow(hwnd);
        CHECK(wp == (dpi | (dpi << 16)) && lp);
        Bounds* r = (Bounds*)lp;
        CHECK(SetWindowPos(hwnd, 0, r->left, r->top, 4*dpi, 2*dpi, 0x14));
        CHECK(InvalidateRect(hwnd, 0, 0));
        return 0;
    }
    if (msg == 15) {
        ULONG_PTR paint[16];
        HANDLE dc = BeginPaint(hwnd, paint);
        int dpi = GetDpiForWindow(hwnd);
        Bounds bg = {0, 0, 4*dpi, 2*dpi};
        CHECK(dc && FillRect(dc, &bg, GetSysColorBrush(5)));
        const WORD* names[] = {L"Button", L"Button", L"ScrollBar", L"Menu"};
        int parts[] = {2, 3, 1, 16};
        for (int i = 0; i < 4; ++i) {
            HANDLE theme = OpenThemeDataForDpi(hwnd, names[i], dpi);
            int x = (24 + 64*i)*dpi/96, size = ((i < 2 ? 13 : 17)*dpi + 48)/96;
            Bounds box = {x, dpi/2, x + size, dpi/2 + size};
            CHECK(theme && !DrawThemeBackground(theme, dc, parts[i], i < 2 ? 5 : i == 2 ? 2 : 1, &box, 0));
            CHECK(!CloseThemeData(theme));
        }
        CHECK(EndPaint(hwnd, paint));
        test_out("DPI painted\n");
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void watch_dpi(void) {
    CHECK(SetThreadDpiAwarenessContext((HANDLE)-4));
    register_class(L"ThemeDpi", dpi_proc);
    HANDLE hwnd = CreateWindowExW(0, L"ThemeDpi", L"Aero DPI", 0x10cf0000, 40, 40, 384, 192, 0, 0, instance, 0);
    CHECK(hwnd);
    MSG msg;
    while (GetMessageW(&msg, 0, 0, 0) > 0) {
        if (msg.msg == 0x10 || (msg.msg == 0x100 && msg.wp == 27)) break;
        DispatchMessageW(&msg);
    }
    CHECK(DestroyWindow(hwnd));
    ExitProcess(0);
}

static void preference(BOOL contrast, DWORD value) {
    HANDLE key;
    CHECK(!RegCreateKeyExW((HANDLE)(long long)-2147483647, contrast ?
        L"Control Panel\\Accessibility\\High Contrast" :
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0, 0, 0, 2, 0, &key, 0));
    if (contrast) {
        WORD flags[] = {'0' + value, 0};
        CHECK(!RegSetValueExW(key, L"Flags", 0, 1, flags, sizeof(flags)));
    } else CHECK(!RegSetValueExW(key, L"AppsUseLightTheme", 0, 4, &value, sizeof(value)));
    CHECK(!RegCloseKey(key));
}

static void signal_event(const char* name) {
    HANDLE event = OpenEventA(2 /* EVENT_MODIFY_STATE */, 0, name);
    CHECK(event && SetEvent(event) && CloseHandle(event));
    ExitProcess(0);
}

static void watch(void) {
    register_class(L"ThemeWatcher", DefWindowProcW);
    HANDLE parent = create_window(L"ThemeWatcher", L"", 0);
    HANDLE child = create_window(L"ThemeWatcher", L"", parent);
    HANDLE theme = open_button();
    HANDLE done = CreateEventA(0, 0, 0, "Local\\ntemu.user_theme.finish");
    CHECK(done);
    test_out("watching\n");
    for (int step = 0; step < 3; ++step) {
        unsigned notified = 0;
        while (notified != 3) {
            MSG msg;
            CHECK(GetMessageW(&msg, 0, 0, 0) > 0);
            if (msg.msg == 0x31a) {
                unsigned bit = msg.hwnd == parent ? 1 : msg.hwnd == child ? 2 : 0;
                CHECK(bit && !(notified & bit));
                notified |= bit;
            }
            DispatchMessageW(&msg);
        }
        if (theme) CHECK(CloseThemeData(theme) == 0);
        if (step == 1) {
            theme = open_button();
            draw_buttons(theme);
            test_out("restored\n");
        } else {
            // High contrast changes the palette, not the existence of the
            // Win11 visual style. This client supports themed high contrast.
            struct { DWORD size, flags; WORD* scheme; } hc = {sizeof(hc)};
            CHECK(SystemParametersInfoW(0x42, sizeof(hc), &hc, 0) && (hc.flags & 1));
            CHECK(IsThemeActive() && GetSysColor(5) == 0);
            theme = OpenThemeData(0, L"Button");
            CHECK(theme);
            test_out("high contrast\n");
        }
    }
    CHECK(CloseThemeData(theme) == 0);
    // Check new clients while the desktop is still in high contrast.
    CHECK(WaitForSingleObject(done, 120000) == 0 && CloseHandle(done));
    CHECK(DestroyWindow(parent));
    ExitProcess(0);
}

// UxTheme packs IMAGEFILE properties according to the loaded DPI set.
// Locate the original strip by dimensions, not by a fixed property index.
static HANDLE native_strip(HANDLE theme, HANDLE dc, int part, int width, int rows) {
    static const int properties[] = {3, 4, 5, 6, 7, 22, 23};
    for (unsigned i = 0; i < sizeof(properties)/sizeof(properties[0]); ++i) {
        HANDLE bitmap = 0;
        if (GetThemeBitmap(theme, part, 1, properties[i], 1, &bitmap) || !bitmap) continue;
        Info info = {sizeof(info)};
        CHECK(GetDIBits(dc, bitmap, 0, 0, 0, &info, 0));
        if (info.width == width && info.height == rows) return bitmap;
    }
    return 0;
}

static void check_plateaus(const WORD* name) {
    HANDLE dc = CreateCompatibleDC(0);
    Info info = {sizeof(info), 26, -26, 1, 32};
    DWORD* pixels = 0;
    HANDLE image = CreateDIBSection(dc, &info, 0, (void**)&pixels, 0, 0);
    CHECK(dc && image && pixels && SelectObject(dc, image));
    HANDLE theme = OpenThemeDataForDpi(0, name, 192);
    CHECK(theme);
    for (int part = 2; part <= 3; ++part) {
        Bounds box = {0, 0, 26, 26};
        test_zero(pixels, 26 * 26 * 4);
        CHECK(!DrawThemeBackground(theme, dc, part, 5, &box, 0) && GdiFlush());
        // A stretched 13px frame repeats every pixel in 2x2 blocks.
        unsigned detail = 0;
        for (int y = 0; y < 26; y += 2)
            for (int x = 0; x < 26; x += 2) {
                DWORD* p = pixels + y * 26 + x;
                if (p[0] != p[1] || p[0] != p[26] || p[0] != p[27]) ++detail;
            }
        CHECK(native_strip(theme, dc, part, 26, 26 * (part == 2 ? 8 : 20)));
        CHECK(detail > 8);
    }
    CHECK(!CloseThemeData(theme) && DeleteDC(dc) && DeleteObject(image));
}

static void check_glyph(const WORD* name, int part, int dpi, int width, int height, int states) {
    // Transparent black preserves the original premultiplied state pixels.
    static DWORD strip[32 * 32 * 4];
    int rows = height * states;
    CHECK(width * rows <= (int)(sizeof(strip)/sizeof(strip[0])));
    HANDLE theme = OpenThemeDataForDpi(0, name, dpi), dc = CreateCompatibleDC(0);
    CHECK(theme && dc);
    HANDLE native = native_strip(theme, dc, part, width, rows);
    CHECK(native);
    Info info = {sizeof(info), width, -rows, 1, 32};
    CHECK(GetDIBits(dc, native, 0, rows, strip, &info, 0) == rows);
    info.height = -height;
    info.image_size = 0;
    DWORD* pixels = 0;
    HANDLE image = CreateDIBSection(dc, &info, 0, (void**)&pixels, 0, 0);
    CHECK(image && pixels && SelectObject(dc, image));
    Bounds box = {0, 0, width, height};
    for (int state = 1; state <= states; ++state) {
        test_zero(pixels, width * height * sizeof(DWORD));
        CHECK(!DrawThemeBackground(theme, dc, part, state, &box, 0) && GdiFlush());
        for (int i = 0; i < width * height; ++i)
            CHECK(pixels[i] == strip[(state-1) * width * height + i]);
    }
    CHECK(!CloseThemeData(theme) && DeleteDC(dc) && DeleteObject(image));
}

static DWORD over_background(DWORD pixel, DWORD background) {
    DWORD result = 0, rest = 255 - (pixel >> 24);
    for (int shift = 0; shift < 32; shift += 8) {
        DWORD channel = ((pixel >> shift) & 255) + (((background >> shift & 255) * rest + 127) / 255);
        result |= channel << shift;
    }
    return result;
}

static void check_arrows(BOOL dark, int dpi, int frame) {
    enum { SBP_ARROWBTN = 1, states = 20 };
    static DWORD strip[52 * 52 * states];
    static DWORD backgrounds[17 * 17 * states];
    int rows = frame * states;
    int side = (17 * dpi + 48) / 96, inset = (side - frame) / 2;
    Bounds box = {0, 0, side, side}, clip = {0, 0, side / 2, side};
    HANDLE theme = OpenThemeDataForDpi(0, dark ? L"DarkMode_DarkTheme::ScrollBar" : L"ScrollBar", dpi);
    HANDLE dc = CreateCompatibleDC(0);
    CHECK(theme && dc);
    HANDLE native = native_strip(theme, dc, SBP_ARROWBTN, frame, rows);
    // A 96 DPI display must not bring the MINDPI=240 strip into the atlas,
    // even when the caller requests a large offscreen destination.
    if (GetDpiForSystem() == 96) CHECK(!native_strip(theme, dc, SBP_ARROWBTN, 32, 32 * states));
    CHECK(native && frame * rows <= (int)(sizeof(strip)/sizeof(strip[0])));
    Info info = {sizeof(info), frame, -rows, 1, 32};
    CHECK(GetDIBits(dc, native, 0, rows, strip, &info, 0) == rows);
    HANDLE background = 0;
    CHECK(!GetThemeBitmap(theme, SBP_ARROWBTN, 1, 2, 1, &background) && background);
    Info bg = {sizeof(bg), 17, -17 * states, 1, 32};
    CHECK(GetDIBits(dc, background, 0, 17 * states, backgrounds, &bg, 0) == 17 * states);
    Info target = {sizeof(target), side, -side, 1, 32};
    DWORD* pixels = 0;
    HANDLE image = CreateDIBSection(dc, &target, 0, (void**)&pixels, 0, 0);
    CHECK(image && pixels && SelectObject(dc, image));
    // Up/down/left/right each have normal, hot, pressed, disabled. Hover is 17..20.
    for (int state = 1; state <= states; ++state) {
        const DWORD* source = strip + (state - 1) * frame * frame;
        const DWORD* tile = backgrounds + (state - 1) * 17 * 17;
        for (int clipped = 0; clipped <= 1; ++clipped) {
            // The 17px background has 8px margins and a single stretch texel.
            test_zero(pixels, side * side * sizeof(DWORD));
            CHECK(!DrawThemeBackground(theme, dc, SBP_ARROWBTN, state, &box, clipped ? &clip : 0));
            CHECK(GdiFlush());
            for (int y = 0; y < side; ++y) {
                for (int x = 0; x < side; ++x) {
                    int sx = x - inset, sy = y - inset;
                    int bx = x < 8 ? x : x >= side - 8 ? x - side + 17 : 8;
                    int by = y < 8 ? y : y >= side - 8 ? y - side + 17 : 8;
                    DWORD expected = tile[by * 17 + bx];
                    if (sx >= 0 && sx < frame && sy >= 0 && sy < frame)
                        expected = over_background(source[sy * frame + sx], expected);
                    if (clipped && x >= clip.right) expected = 0;
                    DWORD actual = pixels[y * side + x];
                    if (actual != expected) {
                        char line[160];
                        wsprintfA(line, "%s dpi=%d state=%d clipped=%d (%d,%d) got=%08x expected=%08x\n",
                                  dark ? "dark" : "light", dpi, state, clipped, x, y, actual, expected);
                        test_out(line);
                        ExitProcess(1);
                    }
                }
            }
        }
    }
    CHECK(!CloseThemeData(theme) && DeleteDC(dc) && DeleteObject(image));
}

static void arrow_pixels(void) {
    // A larger offscreen box alone cannot select the 240+ system DPI resources.
    static const struct { DWORD dpi; int frame; } cases[] = {
        {96, 13}, {120, 16}, {144, 20}, {168, 20}, {192, 20},
        {240, 32}, {288, 39}, {384, 52}
    };
    CHECK(SetThreadDpiAwarenessContext((HANDLE)-4));
    DWORD system_dpi = GetDpiForSystem();
    BOOL checked = 0;
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        DWORD dpi = cases[i].dpi;
        if (system_dpi == 96 ? dpi > 192 : dpi != system_dpi) continue;
        check_arrows(0, dpi, cases[i].frame);
        check_arrows(1, dpi, cases[i].frame);
        checked = 1;
    }
    CHECK(checked);
    char line[64];
    wsprintfA(line, "arrow pixels ok (%u DPI)\n", system_dpi);
    test_out(line);
    ExitProcess(0);
}

static void watch_colors(void) {
    register_class(L"PaletteWatcher", DefWindowProcW);
    HANDLE hwnd = create_window(L"PaletteWatcher", L"", 0);
    dark_caption(hwnd, 1);
    InitCommonControls();
    HANDLE tree = create_window(L"SysTreeView32", L"", hwnd);
    HANDLE ux = GetModuleHandleA("uxtheme.dll");
    unsigned (*prefer)(unsigned) = GetProcAddress(ux, (const char*)135);
    CHECK(prefer && prefer(2) == 0); // Application explicitly selects ForceDark.
    HANDLE brush = GetSysColorBrush(5), dc = CreateCompatibleDC(0);
    Info info = {sizeof(info), 1, -1, 1, 32};
    DWORD* pixel = 0;
    HANDLE bitmap = CreateDIBSection(dc, &info, 0, (void**)&pixel, 0, 0);
    CHECK(hwnd && brush && bitmap && pixel && SelectObject(dc, bitmap));
    test_out("watching colors\n");
    const DWORD colors[] = {0xffffff, 0, 0xffffff};
    for (int step = 0; step < 3; ++step) {
        SendMessageW(tree, 0x111d, 0, 0x345678); // TVM_SETBKCOLOR
        SendMessageW(tree, 0x111e, 0, 0x876543); // TVM_SETTEXTCOLOR
        // Inspect the queued notification before any window proc handles it.
        MSG change;
        CHECK(GetMessageW(&change, tree, 0x15, 0x15) > 0);
        CHECK(change.hwnd == tree && change.msg == 0x15);
        CHECK(prefer(2) == 2);
        CHECK((DWORD)SendMessageW(tree, 0x111f, 0, 0) == 0x345678); // TVM_GETBKCOLOR
        CHECK((DWORD)SendMessageW(tree, 0x1120, 0, 0) == 0x876543); // TVM_GETTEXTCOLOR
        DispatchMessageW(&change);
        unsigned seen = 0;
        while (seen != 7) {
            MSG msg;
            CHECK(GetMessageW(&msg, 0, 0, 0) > 0);
            if (msg.hwnd == hwnd) {
                if (msg.msg == 0x15) seen |= 1;
                if (msg.msg == 0x1a) seen |= 2;
                if (msg.msg == 0x31a) seen |= 4;
            }
            DispatchMessageW(&msg);
        }
        struct { DWORD size, flags; WORD* scheme; } hc = {sizeof(hc)};
        CHECK(SystemParametersInfoW(0x42, sizeof(hc), &hc, 0));
        CHECK((hc.flags & 1) == (step == 1) && IsThemeActive());
        CHECK(dark_attribute(hwnd));
        CHECK(GetSysColor(5) == colors[step] && GetSysColorBrush(5) == brush);
        Bounds rect = {0, 0, 1, 1};
        *pixel = 0xabcdef;
        CHECK(FillRect(dc, &rect, brush) && GdiFlush() && (*pixel & 0xffffff) == colors[step]);
        test_out("colors ok\n");
    }
    CHECK(DeleteDC(dc) && DeleteObject(bitmap) && DestroyWindow(hwnd));
    ExitProcess(0);
}

void mainCRTStartup(void) {
    const char* arg = GetCommandLineA();
    BOOL quoted = 0;
    while (*arg && (quoted || (*arg != ' ' && *arg != '\t'))) {
        if (*arg == '"') quoted = !quoted;
        ++arg;
    }
    while (*arg == ' ' || *arg == '\t') ++arg;
    BOOL offline = !lstrcmpA(arg, "--offline");
    if (offline || !lstrcmpA(arg, "--service") || !lstrcmpA(arg, "--registered")) {
        // Win11 UxTheme #1 sends request 1. Unlike the change-number query,
        // this cannot succeed by reading the session's control section.
        DWORD (*query)(void) = GetProcAddress(GetModuleHandleA("uxtheme.dll"), (const char*)1);
        CHECK(query);
        // A running service without a session and an absent port are distinct.
        DWORD flags = query();
        DWORD error = GetLastError();
        if (offline) {
            CHECK(!flags && error == 0x8007041d);
            test_out(IsThemeActive() ? "style active\n" : "style inactive\n");
        } else if (!lstrcmpA(arg, "--registered")) CHECK(flags == 3 && !error);
        else CHECK(!flags && error == 0xd0000001);
        ExitProcess(0);
    }
    if (!lstrcmpA(arg, "--app-preference")) app_preference();
    if (!lstrcmpA(arg, "--contrast-on")) { preference(1, 1); ExitProcess(0); }
    if (!lstrcmpA(arg, "--contrast-off")) { preference(1, 0); ExitProcess(0); }
    if (!lstrcmpA(arg, "--set-light")) { preference(0, 1); ExitProcess(0); }
    if (!lstrcmpA(arg, "--set-dark")) { preference(0, 0); preference(1, 0); ExitProcess(0); }
    if (!lstrcmpA(arg, "--finish")) signal_event("Local\\ntemu.user_theme.finish");
    if (!lstrcmpA(arg, "--watch")) watch();
    if (!lstrcmpA(arg, "--watch-dpi")) watch_dpi();
    if (!lstrcmpA(arg, "--watch-colors")) watch_colors();
    if (!lstrcmpA(arg, "--menu-audit")) audit_menu();
    if (!lstrcmpA(arg, "--arrows")) arrow_pixels();
    if (!lstrcmpA(arg, "--caption")) caption_pixels(0);
    if (!lstrcmpA(arg, "--caption-dark")) caption_pixels(1);
    if (!lstrcmpA(arg, "--immersive")) {
        HANDLE ux = GetModuleHandleA("uxtheme.dll");
        DWORD (*lookup)(const WORD*) = GetProcAddress(ux, (const char*)96);
        DWORD (*color)(DWORD, DWORD, BOOL, DWORD) = GetProcAddress(ux, "GetImmersiveColorFromColorSetEx");
        CHECK(lookup && color);
        DWORD light = lookup(L"ImmersiveSystemAccentLight1"), dark = lookup(L"ImmersiveSystemAccentDark1");
        CHECK(light == 3 && dark == 5 && lookup(L"ImmersiveSystemAccent") == 4);
        DWORD white = lookup(L"ImmersiveSystemTextDarkTheme");
        CHECK(white != 0xffffffff && (color(100, white, 1, 0) & 0xffffff) == 0xffffff);
        test_out("immersive colors ok\n");
        ExitProcess(0);
    }
    if (!lstrcmpA(arg, "--glyphs")) {
        CHECK(SetThreadDpiAwarenessContext((HANDLE)-4));
        DWORD dpi = GetDpiForSystem();
        if (dpi == 120 || dpi == 144) {
            int side = dpi == 120 ? 20 : 24;
            check_glyph(L"Explorer::TreeView", 2, dpi, side, side, 2);
            test_out("glyphs ok\n");
            ExitProcess(0);
        }
        CHECK(dpi == 192);
        check_plateaus(L"Button");
        check_plateaus(L"DarkMode_DarkTheme::Button");
        check_glyph(L"Menu", 11, 192, 32, 32, 4);
        check_glyph(L"DarkMode::Menu", 11, 192, 32, 32, 4);
        // TVP_GLYPH and TVP_HOTGLYPH, closed and opened.
        for (int part = 2; part <= 4; part += 2) {
            check_glyph(L"Explorer::TreeView", part, 192, 32, 32, 2);
            check_glyph(L"DarkMode_Explorer::TreeView", part, 192, 32, 32, 2);
        }
        check_glyph(L"TreeView", 2, 192, 18, 18, 2);
        check_glyph(L"ItemsView::ListView", 8, 192, 30, 30, 3);
        check_glyph(L"ItemsView::ListView", 9, 192, 30, 30, 3);
        check_glyph(L"Header", 4, 192, 26, 9, 2);
        test_out("glyphs ok\n");
        ExitProcess(0);
    }
    if (!lstrcmpA(arg, "--native-dark")) {
        CHECK(IsThemeActive() && IsAppThemed());
        HANDLE button = OpenThemeData(0, L"DarkMode_DarkTheme::Button");
        CHECK(button);
        draw_button_states(button, 1);
        CHECK(CloseThemeData(button) == 0);
        ExitProcess(0);
    }
    BOOL contrast = !lstrcmpA(arg, "--high-contrast");
    if (contrast || !lstrcmpA(arg, "--dark")) {
        struct { DWORD size, flags; WORD* scheme; } hc = {sizeof(hc)};
        CHECK(SystemParametersInfoW(0x42, sizeof(hc), &hc, 0));
        CHECK((hc.flags & 1) == contrast);
        CHECK(GetSysColor(5) == (contrast ? 0 : 0xffffff));
        CHECK(GetSysColor(8) == (contrast ? 0xffffff : 0));
        HANDLE dc = CreateCompatibleDC(0);
        Info info = {sizeof(info), 2, -1, 1, 32};
        DWORD* pixels = 0;
        HANDLE bitmap = CreateDIBSection(dc, &info, 0, (void**)&pixels, 0, 0);
        CHECK(dc && bitmap && pixels && SelectObject(dc, bitmap));
        Bounds left = {0,0,1,1}, right = {1,0,2,1};
        CHECK(FillRect(dc, &left, GetSysColorBrush(13)));
        CHECK(FillRect(dc, &right, GetSysColorBrush(14)) && GdiFlush());
        CHECK((pixels[0] & 0xffffff) == (contrast ? 0xffff00 : 0x0078d7));
        CHECK((pixels[1] & 0xffffff) == (contrast ? 0 : 0xffffff));
        if (contrast) {
            // DrawState renders disabled text through a monochrome mask. Both
            // ends of the label must survive expansion, not just its underline.
            Info label = {sizeof(label), 120, -32, 1, 32};
            DWORD* bits = 0;
            HANDLE image = CreateDIBSection(dc, &label, 0, (void**)&bits, 0, 0);
            CHECK(image && bits && SelectObject(dc, image) == bitmap);
            test_zero(bits, 120 * 32 * 4);
            CHECK(DrawStateW(dc, 0, 0, (LONG_PTR)L"查找下一个(&F)", 9, 0, 0, 120, 32, 0x22));
            CHECK(GdiFlush());
            unsigned ink = 0, count = 0;
            for (int i = 0; i < 120 * 32; ++i) {
                if (!(bits[i] & 0xffffff)) continue;
                ink |= 1u << ((i % 120) / 16);
                ++count;
            }
            CHECK((ink & 15) == 15 && count > 80 && count < 1200);
            CHECK(SelectObject(dc, bitmap) == image && DeleteObject(image));
        }
        CHECK(DeleteDC(dc) && DeleteObject(bitmap));
        test_out("palette ok\n");
        ExitProcess(0);
    }
    if (!lstrcmpA(arg, "--classic")) {
        CHECK(!IsThemeActive() && !IsAppThemed());
        CHECK(!OpenThemeData(0, L"Button"));
        test_out("user_theme classic ok\n");
        ExitProcess(0);
    }
    BOOL first = !lstrcmpA(arg, "--first"), second = !lstrcmpA(arg, "--second");
    CHECK(!*arg || first || second);
    HANDLE theme = open_button();
    HANDLE ready = 0, done = 0;
    if (first || second) {
        // Both roles create both events, so launch order does not matter.
        ready = CreateEventA(0, 0, 0, "Local\\ntemu.user_theme.ready");
        done = CreateEventA(0, 0, 0, "Local\\ntemu.user_theme.done");
        CHECK(ready && done);
        if (first) CHECK(SetEvent(ready));
        else CHECK(WaitForSingleObject(ready, 30000) == 0);
    }
    draw_buttons(theme);
    if (first || second) {
        // Keep the first HTHEME live throughout the second process's draws.
        if (second) CHECK(SetEvent(done));
        else CHECK(WaitForSingleObject(done, 30000) == 0);
        CHECK(CloseHandle(ready) && CloseHandle(done));
    }
    CHECK(CloseThemeData(theme) == 0);
    test_out("user_theme ok\n");
    ExitProcess(0);
}
