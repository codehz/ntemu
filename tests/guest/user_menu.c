#include "user_window.h"

typedef struct {
    DWORD size, mask, style, height;
    HANDLE background;
    DWORD help;
    ULONG_PTR data;
} MenuInfo;
__declspec(dllimport) BOOL SetMenuInfo(HANDLE, const MenuInfo*);
__declspec(dllimport) HANDLE GetSysColorBrush(int);
__declspec(dllimport) BOOL GetMenuInfo(HANDLE, MenuInfo*);
__declspec(dllimport) BOOL SetMenuContextHelpId(HANDLE, DWORD);
__declspec(dllimport) DWORD GetMenuContextHelpId(HANDLE);
__declspec(dllimport) BOOL GetMenuItemRect(HANDLE, HANDLE, DWORD, long*);
__declspec(dllimport) HANDLE LoadMenuW(HANDLE, const WORD*);
__declspec(dllimport) HANDLE GetSystemMenu(HANDLE, BOOL);
__declspec(dllimport) HANDLE GetMenu(HANDLE);
__declspec(dllimport) HANDLE GetSubMenu(HANDLE, int);
__declspec(dllimport) BOOL SetMenu(HANDLE, HANDLE);
__declspec(dllimport) DWORD GetMenuItemID(HANDLE, int);
__declspec(dllimport) int GetMenuStringW(HANDLE, DWORD, WORD*, int, DWORD);
__declspec(dllimport) DWORD EnableMenuItem(HANDLE, DWORD, DWORD);
__declspec(dllimport) DWORD CheckMenuItem(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL CheckMenuRadioItem(HANDLE, DWORD, DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL AppendMenuW(HANDLE, DWORD, ULONG_PTR, const WORD*);
__declspec(dllimport) BOOL InsertMenuW(HANDLE, DWORD, DWORD, ULONG_PTR, const WORD*);
__declspec(dllimport) BOOL RemoveMenu(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) int TrackPopupMenuEx(HANDLE, DWORD, int, int, HANDLE, void*);
__declspec(dllimport) HANDLE SetActiveWindow(HANDLE);
__declspec(dllimport) BOOL PeekMessageW(void*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(void*);
__declspec(dllimport) ULONG_PTR SetTimer(HANDLE, ULONG_PTR, DWORD, void*);
__declspec(dllimport) BOOL KillTimer(HANDLE, ULONG_PTR);
__declspec(dllimport) BOOL EndMenu(void);

__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetClientRect(HANDLE, long*);
__declspec(dllimport) BOOL ClientToScreen(HANDLE, long*);
__declspec(dllimport) HANDLE GetCapture(void);
__declspec(dllimport) HANDLE SetCapture(HANDLE);
__declspec(dllimport) BOOL ReleaseCapture(void);
__declspec(dllimport) BOOL SetKeyboardState(BYTE*);
__declspec(dllimport) DWORD GetTickCount(void);
__declspec(dllimport) const WORD* GetCommandLineW(void);
__declspec(dllimport) __declspec(noreturn) void ExitThread(DWORD);
__declspec(dllimport) BOOL GetMessageW(void*, HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL TranslateMessage(void*);
__declspec(dllimport) void PostQuitMessage(int);
__declspec(dllimport) BOOL SetProcessDPIAware(void);
__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) HANDLE GetWindowDC(HANDLE);
__declspec(dllimport) DWORD GetSysColor(int);
__declspec(dllimport) HANDLE CreateFontW(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,const WORD*);
__declspec(dllimport) HANDLE SelectObject(HANDLE, HANDLE);
__declspec(dllimport) BOOL DeleteObject(HANDLE);
__declspec(dllimport) BOOL TextOutW(HANDLE, int, int, const WORD*, int);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) int GetDIBits(HANDLE, HANDLE, unsigned, unsigned, void*, void*, unsigned);
__declspec(dllimport) DWORD GetPixel(HANDLE, int, int);
__declspec(dllimport) long GetWindowLongW(HANDLE, int);
__declspec(dllimport) long SetWindowLongW(HANDLE, int, long);
__declspec(dllimport) BOOL DrawMenuBar(HANDLE);
__declspec(dllimport) BOOL SetMenuItemInfoW(HANDLE, DWORD, BOOL, void*);
__declspec(dllimport) BOOL GetMenuItemInfoW(HANDLE, DWORD, BOOL, void*);
__declspec(dllimport) BOOL SetMenuDefaultItem(HANDLE, DWORD, DWORD);
__declspec(dllimport) DWORD GetMenuDefaultItem(HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL HiliteMenuItem(HANDLE, HANDLE, DWORD, DWORD);
__declspec(dllimport) HANDLE CreateSolidBrush(DWORD);
__declspec(dllimport) HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
__declspec(dllimport) int FillRect(HANDLE, const int*, HANDLE);
typedef struct {
    DWORD size, mask, type, state, id, pad;
    HANDLE submenu, checked, unchecked;
    ULONG_PTR data;
    WORD* text; DWORD length, pad2; HANDLE bitmap;
} MenuItemInfo;
typedef struct { long x, y; } MenuPoint;
__declspec(dllimport) int MenuItemFromPoint(HANDLE, HANDLE, MenuPoint);
static int bar_draws;
static int pixel_test, dark;
static DWORD tab_widths[2], row_heights[4], columns[4], popup_width_px;
static HANDLE child, context_target, dynamic, hover_menu, captured;
static LONG_PTR context_point;
static DWORD hover_start;
static int interactive, sequence, checked, hover;
static int inset_x = 3, inset_y = 3;
static unsigned command, initialized;
static int timed_out;
static int close_requests;
static HANDLE measuring;
static long measured_width;
static int breaks, break_line, break_count, break_draws, break_init, break_themed;
static HANDLE break_popup;
// Owner-draw slots: popup owner-draw, popup HBMMENU_CALLBACK, bar owner-draw,
// bar HBMMENU_CALLBACK. The normal item 503 must get no callbacks.
static const DWORD od_ids[4] = {501, 502, 601, 602};
static const ULONG_PTR od_data[4] = {0x501001, 0x501002, 0x501003, 0x501004};
static const DWORD od_widths[4] = {96, 72, 110, 90};
static const DWORD od_heights[4] = {30, 24, 22, 22};
static const DWORD od_colors[4] = {0x112233, 0x445566, 0x778899, 0x99aabb};
static int od_test, od_uah_accepted, od_mutate, od_mutated;
static DWORD od_state[4];
static HANDLE od_menu;
static HANDLE image_menu;
static int image_draws;
static int od_measured[4], od_uah_measured[4], od_drawn[4], od_uah_drawn[4];
static int od_slot_by_id(DWORD id) {
    for (int i = 0; i < 4; ++i) if (od_ids[i] == id) return i;
    return -1;
}
static int od_slot_by_data(ULONG_PTR data) {
    for (int i = 0; i < 4; ++i) if (od_data[i] == data) return i;
    return -1;
}
static void od_reset(void) {
    od_uah_accepted = od_mutate = od_mutated = 0;
    for (int i = 0; i < 4; ++i)
        od_measured[i] = od_uah_measured[i] = od_drawn[i] = od_uah_drawn[i] = 0;
}
static void od_info(HANDLE menu, DWORD id, int slot, DWORD type, int callback_bitmap) {
    MenuItemInfo info;
    test_zero(&info, sizeof(info));
    info.size = sizeof(info);
    info.mask = 0x100 | 0x20 | (callback_bitmap ? 0x80 : 0); // MIIM_FTYPE|MIIM_DATA|MIIM_BITMAP
    info.type = type;
    info.id = id;
    info.data = od_data[slot];
    if (callback_bitmap) info.bitmap = (HANDLE)-1; // HBMMENU_CALLBACK
    CHECK(SetMenuItemInfoW(menu, id, 0, &info));
}

static LONG_PTR point(long x, long y) {
    return (WORD)x | ((LONG_PTR)(WORD)y << 16);
}

static long middle(long a, long b) { return a + (b - a) / 2; }

static void popup_rect(HANDLE menu, DWORD index, long* r) {
    CHECK(GetMenuItemRect(0, menu, index, r));
    CHECK(r[0] < r[2] && r[1] < r[3]);
}

enum { CrossIntoChild = 0x8001, ClickExit, MeasurePopup, DismissBar };

static int bar_ink(HANDLE dc, const long* tab) {
    int ink = 255;
    for (int y = tab[1]; y < tab[3] - 1; ++y) {
        for (int x = tab[0]; x < tab[2]; ++x) {
            int v = GetPixel(dc, x, y) & 255;
            if (v < ink) ink = v;
        }
    }
    return ink;
}

static void check_bar_pixels(HANDLE host, HANDLE bar) {
    long tab[4], client[2] = {0};
    // The hidden host has no UxTheme nonclient state before activation.
    CHECK(GetMenuItemRect(host, bar, 0, tab) && tab[0] < tab[2]);
    HANDLE dc = GetWindowDC(host);
    CHECK(dc && DefWindowProcW(host, 0x86, 1, 0));
    CHECK(GetMenuItemRect(host, bar, 0, tab) && ClientToScreen(host, client));
    long second[4];
    CHECK(GetMenuItemRect(host, bar, 1, second));
    CHECK(tab_widths[0] && tab[2] - tab[0] == (long)tab_widths[0]);
    CHECK(second[0] == tab[2] && second[2] - second[0] == (long)tab_widths[1]);
    CHECK(tab[3] - tab[1] == 38 && tab[3] + 1 == client[1]);
    CHECK(GetPixel(dc, 300, tab[3]) == GetSysColor(4));
    if (!dark) {
        CHECK(GetPixel(dc, 300, tab[3] - 1) == 0xf2f2f2);
        CHECK(GetPixel(dc, 300, tab[3] - 2) == 0xffffff);
        // Win11 zh-CN menu: 31px cell at 192 DPI, not twice the 17px cell.
        // Compare ink rows against a direct draw on the unused half of the bar.
        HANDLE font = CreateFontW(-24, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, L"Microsoft YaHei UI");
        HANDLE old = SelectObject(dc, font);
        CHECK(font && old && TextOutW(dc, 260, tab[1] + 3, L"File", 4));
        int rows = 0;
        for (int y = tab[1]; y < tab[3]; ++y) {
            int actual = 0, reference = 0;
            for (int x = 0; x < 44; ++x) {
                actual |= (GetPixel(dc, tab[0] + 16 + x, y) & 255) < 128;
                reference |= (GetPixel(dc, 260 + x, y) & 255) < 128;
            }
            CHECK(actual == reference);
            rows += actual;
        }
        CHECK(rows > 10 && SelectObject(dc, old) == font && DeleteObject(font));
        // WM_NCACTIVATE must recolor the same cached, still-enabled File tab.
        CHECK(bar_ink(dc, tab) == 0);
        CHECK(DefWindowProcW(host, 0x86, 0, 0));
        CHECK(bar_ink(dc, tab) == 0x6d);
        CHECK(DefWindowProcW(host, 0x86, 1, 0));
        CHECK(bar_ink(dc, tab) == 0);
    }
    CHECK(ReleaseDC(host, dc));
}

static void check_popup_theme(HANDLE dc) {
    // MENU_POPUPBORDERS emits a 3x3 grid with one-pixel margins even at
    // 192 DPI. Compare its center scanline, not a DPI-scaled border width.
    HANDLE ux = GetModuleHandleA("uxtheme.dll");
    HANDLE (*open)(HANDLE, const WORD*, DWORD) = GetProcAddress(ux, "OpenThemeDataForDpi");
    long (*bitmap)(HANDLE, int, int, int, DWORD, HANDLE*) = GetProcAddress(ux, "GetThemeBitmap");
    long (*close)(HANDLE) = GetProcAddress(ux, "CloseThemeData");
    CHECK(open && bitmap && close);
    HANDLE theme = open(0, dark ? L"DarkMode::Menu" : L"Menu", 192), image = 0;
    CHECK(theme && !bitmap(theme, 10, 0, 2, 1, &image) && image);
    DWORD pixels[9], info[10] = {40, 3, (DWORD)-3, (32u << 16) | 1};
    CHECK(GetDIBits(dc, image, 0, 3, pixels, info, 0) == 3);
    // These Aero texels are opaque gray: RGB and COLORREF agree.
    CHECK(pixels[3] != pixels[4]);
    CHECK(GetPixel(dc, 0, 20) == (pixels[3] & 0xffffff));
    CHECK(GetPixel(dc, 1, 20) == (pixels[4] & 0xffffff));
    // Compare the original popup background and disabled-hot item to the
    // same resources drawn independently. The gutter is a separate part.
    long (*draw)(HANDLE, HANDLE, int, int, const long*, const long*) = GetProcAddress(ux, "DrawThemeBackground");
    DWORD background = GetPixel(dc, 2, 20), edge = GetPixel(dc, 15, 70);
    DWORD corner = GetPixel(dc, 15, 60), hot = GetPixel(dc, 48, 70);
    DWORD line = GetPixel(dc, 48, 53);
    CHECK(line == (dark ? 0x3e3e3e : 0xd7d7d7));
    CHECK(GetPixel(dc, 48, 52) != line && GetPixel(dc, 48, 54) != line);
    CHECK(GetPixel(dc, 20, 53) != line && GetPixel(dc, 21, 53) == line);
    long reference[4] = {15, 60, 145, 104};
    CHECK(draw && !draw(theme, dc, 9, 0, reference, 0));
    CHECK(GetPixel(dc, 48, 70) == background);
    CHECK(!draw(theme, dc, 27, 4, reference, 0));
    CHECK(hot != background && hot == GetPixel(dc, 48, 70));
    CHECK(edge == GetPixel(dc, 15, 70) && corner != edge && corner != hot);
    CHECK(!close(theme));
}

static void check_popup_pixels(HANDLE hwnd) {
    HANDLE popup = GetCapture(), dc = GetWindowDC(popup);
    CHECK(popup && dc);
    long row[4];
    HANDLE menu = GetSubMenu(GetMenu(hwnd), 0);
    for (int i = 0; i < 4; ++i) {
        popup_rect(menu, i, row);
        CHECK(row[3] - row[1] == (long)row_heights[i]);
        CHECK(row[2] - row[0] == (long)popup_width_px);
    }
    // 192 DPI, first row checked, third row disabled and under the pointer.
    check_popup_theme(dc);
    CHECK(ReleaseDC(popup, dc));
    pixel_test = 0;
    CHECK(EndMenu());
}

__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) HANDLE SetWindowsHookExW(int, LONG_PTR (__stdcall*)(int, ULONG_PTR, LONG_PTR), HANDLE, DWORD);
__declspec(dllimport) BOOL UnhookWindowsHookEx(HANDLE);
static HANDLE char_menu;
__declspec(dllimport) BOOL SetWindowPos(HANDLE, HANDLE, int, int, int, int, DWORD);
__declspec(dllimport) BOOL GetWindowRect(HANDLE, long*);
static HANDLE tall_menu;
static long first_top;
static int filtered_keys, menu_chars;
static LONG_PTR __stdcall menu_filter(int code, ULONG_PTR wp, LONG_PTR lp) {
    ULONG_PTR* msg = (ULONG_PTR*)lp;
    if (code == 2 && msg[1] == 0x100 && msg[2] == 27) {
        ++filtered_keys;
        return 1;
    }
    return 0;
}

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (tall_menu && msg == 0x800a) {
        long bounds[4], r[4];
        CHECK(GetWindowRect(GetCapture(), bounds));
        CHECK(bounds[3] - bounds[1] == 96);
        CHECK(bounds[0] >= 220 || bounds[1] >= 180 || bounds[2] <= 100 || bounds[3] <= 100);
        popup_rect(tall_menu, wp == 2 ? 11 : 0, r);
        if (wp == 0) first_top = r[1];
        if (wp == 1) CHECK(r[1] < first_top);
        if (wp != 1) {
            CHECK(r[1] > bounds[1] && r[3] < bounds[3]);
            MenuPoint pt = {middle(r[0], r[2]), middle(r[1], r[3])};
            CHECK(MenuItemFromPoint(0, tall_menu, pt) == (wp ? 11 : 0));
            pt.y = bounds[1] + 6;
            CHECK(MenuItemFromPoint(0, tall_menu, pt) == -1);
        }
        return 0;
    }
    if (char_menu && msg == 0x120) {
        CHECK((HANDLE)lp == char_menu && (wp >> 16) == 0x10);
        ++menu_chars;
        return ((WORD)wp == 0x4e2d ? 0x30000 : 0x20000) | 1;
    }
    if (pixel_test && msg == 0x92) { // WM_UAHDRAWMENUITEM
        const DWORD *draw = (const DWORD*)lp;
        if (!(draw[0x50 / 4] & 1) && !draw[0x58 / 4]) {
            // Both the initial UxTheme DC and tracking repaint must match
            // the screen hit rectangle (test window at the origin).
            long tab[4];
            CHECK(GetMenuItemRect(hwnd, GetMenu(hwnd), 0, tab));
            for (int i = 0; i < 4; ++i) CHECK((long)draw[0x28 / 4 + i] == tab[i]);
            ++bar_draws;
        }
    }
    if (od_test && msg == 0x93) { // WM_UAHINITMENU: record whether theming was accepted.
        LONG_PTR accepted = DefWindowProcW(hwnd, msg, wp, lp);
        od_uah_accepted = accepted != 0;
        return accepted;
    }
    if (od_test && msg == 0x92) { // WM_UAHDRAWMENUITEM follows WM_DRAWITEM.
        const DWORD *draw = (const DWORD*)lp;
        int s = od_slot_by_id(draw[0x08 / 4]);
        if (s >= 0) {
            CHECK(od_drawn[s]);
            od_uah_drawn[s] = 1;
        }
    }
    if (od_test && msg == 0x2c) { // WM_MEASUREITEM: application sizes the row.
        const DWORD *item = (const DWORD*)lp;
        int s = od_slot_by_data((ULONG_PTR)item[6] | ((ULONG_PTR)item[7] << 32));
        CHECK(s >= 0 && item[0] == 1 && item[2] == od_ids[s]); // ODT_MENU
        ((DWORD*)lp)[3] = od_widths[s];
        ((DWORD*)lp)[4] = od_heights[s];
        od_measured[s] = 1;
        return 1;
    }
    if (od_test && msg == 0x2b) { // WM_DRAWITEM: application paints the row.
        const DWORD *item = (const DWORD*)lp;
        int s = od_slot_by_data((ULONG_PTR)item[14] | ((ULONG_PTR)item[15] << 32));
        CHECK(s >= 0 && item[0] == 1 && item[2] == od_ids[s] && item[3] == 1);
        CHECK(((HANDLE*)lp)[3] == od_menu);
        od_state[s] = item[4];
        if (!od_uah_accepted) {
            CHECK(item[12] - item[10] >= od_widths[s]);
            CHECK(item[13] - item[11] == (s < 2 ? od_heights[s] : 19));
        }
        HANDLE brush = CreateSolidBrush(od_colors[s]);
        CHECK(brush && FillRect(((HANDLE*)lp)[4], (const int*)item + 10, brush) && DeleteObject(brush));
        od_drawn[s] = 1;
        if (od_mutate && s == 0 && !od_mutated) {
            od_mutated = 1;
            if (od_mutate == 1) CHECK(RemoveMenu(od_menu, 502, 0));
            else CHECK(EndMenu());
        }
        return 1;
    }
    if (msg == DismissBar) {
        CHECK(GetCapture() && EndMenu());
        return 0;
    }
    if ((pixel_test || inset_x != 3) && msg == 0x94) { // WM_UAHMEASUREMENUITEM
        const DWORD *measure = (const DWORD*)lp;
        DWORD index = measure[0x38 / 4];
        if (od_test) {
            int s = od_slot_by_id(measure[0x08 / 4]);
            if (s >= 0) {
                // UAH measures after the application sized the row and
                // must see the application's dimensions in the packet.
                CHECK(od_measured[s]);
                CHECK(measure[3] == od_widths[s] && measure[4] == od_heights[s]);
                od_uah_measured[s] = 1;
                return DefWindowProcW(hwnd, msg, wp, lp);
            }
        }
        LONG_PTR result = DefWindowProcW(hwnd, msg, wp, lp);
        if (!pixel_test) {
            if ((measure[0x30 / 4] & 1) && index == 1) row_heights[1] = measure[4];
            return result;
        }
        if (measure[0x30 / 4] & 1) {
            CHECK(index < 4 && measure[4]);
            row_heights[index] = measure[4];
            DWORD width = measure[3] + 2 * 14; // two average menu characters at 192 DPI
            for (int i = 0; i < 4; ++i) {
                DWORD column = measure[0x3c / 4 + 2 * i];
                if (column > columns[i]) columns[i] = column;
                width += columns[i];
            }
            if (width > popup_width_px) popup_width_px = width;
        } else {
            CHECK(index < 2 && measure[3] && measure[4] == 38);
            tab_widths[index] = measure[3];
        }
        return result;
    }
    if (pixel_test && msg == 0x113) {
        CHECK(KillTimer(hwnd, wp));
        if (wp == 46) {
            CHECK(PostMessageW(GetCapture(), 0x200, 0, point(30, 70)));
            CHECK(SetTimer(hwnd, 47, 20, 0));
        } else {
            CHECK(wp == 47);
            check_popup_pixels(hwnd);
        }
        return 0;
    }
    if (msg == WM_NCCREATE) return 1;
    if (!interactive && msg == 0x112 && (wp & 0xfff0) == 0xf060) {
        CHECK(!GetCapture());
        ++close_requests;
        return 0;
    }
    if (interactive && hwnd == child && (msg == 0x201 || msg == 0x202)) {
        CHECK(!GetCapture());
        test_out(msg == 0x201 ? "child down\n" : "child up\n");
        return 0;
    }
    if (msg == 0x7b && hwnd != child) {
        context_target = (HANDLE)wp;
        context_point = lp;
        if (interactive) TrackPopupMenuEx(GetSubMenu(GetMenu(hwnd), 1), 2,
            lp == -1 ? 300 : (short)lp, lp == -1 ? 300 : (short)(lp >> 16), hwnd, 0);
        return 0;
    }
    if (msg == WM_DESTROY && interactive && hwnd != child) PostQuitMessage(0);
    if (msg == 0x117) {
        ++initialized;
        if (dynamic && (HANDLE)wp == dynamic) {
            // Like Regedit's Favorites, use the new command itself as the insertion anchor.
            CHECK(InsertMenuW(dynamic, 204, 8, 204, L"&&More &Options"));
            CHECK(EnableMenuItem(dynamic, 201, 3) == 0);
        }
        if (hover && (HANDLE)wp == hover_menu) {
            CHECK(GetTickCount() - hover_start >= 350);
            CHECK(captured && GetCapture() == captured && IsWindow(captured));
            // WM_INITMENUPOPUP precedes layout. Query the child on the next dispatch.
            CHECK(PostMessageW(hwnd, CrossIntoChild, 0, 0));
            hover = 2;
        }
    }
    if (msg == CrossIntoChild) {
        long parent[4], trigger[4], item[4];
        HANDLE edit = GetSubMenu(GetMenu(hwnd), 1);
        popup_rect(edit, 0, parent);
        popup_rect(edit, 1, trigger);
        popup_rect(hover_menu, 0, item);
        CHECK(item[1] == trigger[1] && item[0] == trigger[2] + 2 * inset_x);
        parent[0] = parent[1] = 0;
        CHECK(ClientToScreen(captured, parent));
        LONG_PTR edge = point(trigger[2] - 1 - parent[0], middle(trigger[1], trigger[3]) - parent[1]);
        LONG_PTR inside = point(middle(item[0], item[2]) - parent[0], middle(item[1], item[3]) - parent[1]);
        CHECK(PostMessageW(captured, 0x200, 0, edge));
        CHECK(PostMessageW(captured, 0x200, 0, point(trigger[2] - parent[0], trigger[1] - parent[1])));
        CHECK(PostMessageW(captured, 0x200, 0, inside));
        CHECK(PostMessageW(captured, 0x205, 0, inside));
        return 0;
    }
    if (msg == ClickExit) {
        long item[4], origin[2] = {0};
        popup_rect(GetSubMenu(GetMenu(hwnd), 0), 3, item);
        CHECK(ClientToScreen(hwnd, origin));
        // The right frame must not accept the command; the adjacent content must.
        CHECK(PostMessageW(hwnd, 0x202, 0, point(item[2] - origin[0], item[1] - origin[1])));
        CHECK(PostMessageW(hwnd, 0x202, 0, point(item[2] - 1 - origin[0], item[1] - origin[1])));
        return 0;
    }
    if (msg == MeasurePopup) {
        long item[4];
        popup_rect(measuring, 0, item);
        measured_width = item[2] - item[0];
        CHECK(EndMenu());
        return 0;
    }
    if (dynamic) {
        if (msg == 0x211) { CHECK(wp && !sequence); sequence = 1; }
        if (msg == 0x116) { CHECK(sequence == 1 && (HANDLE)wp == dynamic); sequence = 2; }
        if (msg == 0x117) { CHECK(sequence == 2); sequence = 3; }
        if (msg == 0x11f && lp) {
            CHECK(sequence == 3 && (HANDLE)lp == dynamic);
            if ((WORD)wp == 204 && (wp & (8 << 16))) checked = 1;
        }
        if (msg == 0x125) { CHECK(sequence == 3 && (HANDLE)wp == dynamic); sequence = 4; }
        if (msg == 0x11f && !lp) { CHECK(sequence == 4 && (DWORD)wp == 0xffff0000); sequence = 5; }
        if (msg == 0x212) { CHECK(sequence == 5 && wp); sequence = 6; }
    }
    if (msg == 0x113 && (wp == 43 || wp == 44 || wp == 45)) {
        CHECK(KillTimer(hwnd, wp));
        captured = GetCapture();
        CHECK(captured && captured != hwnd);
        if (wp == 43) {
            long first[4], zoom[4];
            HANDLE edit = GetSubMenu(GetMenu(hwnd), 1);
            popup_rect(edit, 0, first);
            popup_rect(edit, 1, zoom);
            hover_start = GetTickCount();
            CHECK(PostMessageW(captured, 0x200, 0, point(middle(zoom[0], zoom[2]) - 30,
                                                       middle(zoom[1], zoom[3]) - 50)));
        } else if (wp == 44) CHECK(SetCapture(hwnd) == captured);
        else {
            CHECK(SetActiveWindow(0) == hwnd);
            CHECK(!GetCapture());
        }
    }
    if (msg == 0x113 && wp == 42) {
        CHECK(KillTimer(hwnd, wp));
        long rows[4][4], invalid[4];
        HANDLE file = GetSubMenu(GetMenu(hwnd), 0);
        for (int i = 0; i < 4; ++i) {
            popup_rect(file, i, rows[i]);
            CHECK(rows[i][0] == 30 + inset_x && rows[i][2] == rows[0][2]);
            CHECK(rows[i][1] == (i ? rows[i - 1][3] : 50 + inset_y));
        }
        long bounds[4], origin[2] = {0};
        CHECK(GetClientRect(GetCapture(), bounds) && ClientToScreen(GetCapture(), origin));
        int outline = inset_x == 3 ? 0 : 1;
        CHECK(origin[0] == 30 + outline && origin[1] == 50 + outline);
        CHECK(origin[0] + bounds[2] == rows[0][2] + inset_x - outline);
        CHECK(origin[1] + bounds[3] == rows[3][3] + inset_y - outline);
        long separator = rows[1][3] - rows[1][1];
        if (outline) CHECK(separator == (long)row_heights[1]);
        CHECK(separator < rows[0][3] - rows[0][1] && separator < rows[2][3] - rows[2][1]);
        CHECK(!GetMenuItemRect(0, file, 4, invalid));
        timed_out = 1;
        CHECK(EndMenu());
    }
    if (breaks && msg == 0x93 && ((const HANDLE*)lp)[0] == break_popup) {
        // Original UxTheme may decline a menu with explicit column breaks.
        LONG_PTR accepted = DefWindowProcW(hwnd, msg, wp, lp);
        ++break_init;
        break_themed = accepted != 0;
        return accepted;
    }
    if (image_menu && msg == 0x92 && ((HANDLE*)lp)[8] == image_menu) ++image_draws;
    if (image_menu && msg == 0x8009) {
        HANDLE popup = GetCapture(), dc = GetDC(popup);
        long origin[2] = {0}, r[4];
        CHECK(dc && ClientToScreen(popup, origin));
        if (inset_x != 3) CHECK(image_draws >= 3);
        for (int i = 0; i < 3; ++i) {
            popup_rect(image_menu, i, r);
            int y = middle(r[1], r[3]) - origin[1], ink = 0, back = 0;
            for (int x = r[0] - origin[0]; x < r[2] - origin[0]; ++x) {
                DWORD pixel = GetPixel(dc, x, y);
                ink += pixel == (i == 2 ? 0x561234 : 0x341256);
                back += pixel == 0x246813;
            }
            CHECK(ink >= 4);
            CHECK(back >= 4);
        }
        CHECK(ReleaseDC(popup, dc) && EndMenu());
        return 0;
    }
    if (msg == 0x113 && wp == 53 && od_test) {
        CHECK(KillTimer(hwnd, wp));
        HANDLE popup = GetCapture(), dc = GetWindowDC(popup);
        CHECK(popup && dc);
        long r[4];
        popup_rect(od_menu, 0, r);
        if (!od_uah_accepted) CHECK(r[3] - r[1] == 30);
        CHECK(GetPixel(dc, middle(r[0], r[2]) - 30, middle(r[1], r[3]) - 50) == od_colors[0]);
        popup_rect(od_menu, 1, r);
        if (!od_uah_accepted) CHECK(r[3] - r[1] == 24);
        CHECK(GetPixel(dc, r[0] + 2 - 30, middle(r[1], r[3]) - 50) == od_colors[1]);
        popup_rect(od_menu, 2, r);
        CHECK(GetPixel(dc, middle(r[0], r[2]) - 30, middle(r[1], r[3]) - 50) != od_colors[0]);
        CHECK(ReleaseDC(popup, dc));
        CHECK(od_measured[0] && od_measured[1] && od_drawn[0] && od_drawn[1]);
        CHECK(!od_measured[2] && !od_drawn[2]);
        if (od_uah_accepted)
            CHECK(od_uah_measured[0] && od_uah_measured[1] && od_uah_drawn[0] && od_uah_drawn[1]);
        CHECK(EndMenu());
        return 0;
    }
    if (breaks && msg == 0x92 && (((const DWORD*)lp)[0x50 / 4] & 1)) ++break_draws;
    if (msg == 0x113 && wp == 51) {
        CHECK(KillTimer(hwnd, wp));
        HANDLE popup = GetCapture();
        CHECK(popup);
        long rows[5][4], origin[2] = {0}, bounds[4];
        CHECK(GetClientRect(popup, bounds) && ClientToScreen(popup, origin));
        for (int i = 0; i < break_count; ++i) popup_rect(break_popup, i, rows[i]);
        // Columns share a top; rows stack within their own column.
        CHECK(rows[1][1] == rows[0][3] && rows[1][0] == rows[0][0]);
        CHECK(rows[2][1] == rows[0][1] && rows[2][0] > rows[1][2]);
        CHECK(rows[2][2] - rows[2][0] != rows[0][2] - rows[0][0]);
        if (break_count > 3) CHECK(rows[3][1] == rows[2][3] && rows[3][0] == rows[2][0]);
        if (break_count > 4) CHECK(rows[4][1] == rows[3][3] && rows[4][3] > rows[1][3]);
        int outline = inset_x == 3 ? 0 : 1;
        CHECK(rows[0][0] == origin[0] + inset_x - outline);
        CHECK(rows[2][2] + inset_x - outline == origin[0] + bounds[2]);
        int last = break_count == 5 ? 4 : 1;
        CHECK(rows[last][3] + inset_y - outline == origin[1] + bounds[3]);
        MenuPoint pt = {middle(rows[0][0], rows[0][2]), middle(rows[0][1], rows[0][3])};
        CHECK(MenuItemFromPoint(0, break_popup, pt) == 0);
        pt.x = middle(rows[2][0], rows[2][2]);
        CHECK(MenuItemFromPoint(0, break_popup, pt) == 2);
        if (break_count == 3)
            CHECK(MenuItemFromPoint(0, break_popup, (MenuPoint){pt.x, rows[1][1]}) == -1);
        pt.x = rows[1][2] + 1;
        CHECK(MenuItemFromPoint(0, break_popup, pt) == -1);
        // MENUBARBREAK draws a divider in the gap; MENUBREAK leaves it bare.
        HANDLE dc = GetDC(popup);
        CHECK(dc);
        int line = 0;
        for (long x = rows[1][2] - origin[0]; x < rows[2][0] - origin[0]; ++x)
            line += GetPixel(dc, x, middle(rows[0][1], rows[0][3]) - origin[1]) == GetSysColor(16);
        CHECK(ReleaseDC(popup, dc));
        if (break_line) CHECK(line > 0);
        else CHECK(line == 0);
        CHECK(PostMessageW(popup, 0x202, 0, point(rows[2][0] - origin[0], pt.y - origin[1])));
    }
    if (msg == 0x111) {
        CHECK(lp == 0);
        command = wp;
        if (interactive) test_out(wp == 202 ? "Zoom In\n" : wp == 201 ? "Copy\n" : "Exit\n");
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD GetLastError(void);

typedef HANDLE (*Create)(void);
typedef int (*Query)(HANDLE);

static long popup_width(HANDLE hwnd, HANDLE menu, const WORD* text) {
    CHECK(AppendMenuW(menu, 0, 301, text));
    measuring = menu;
    measured_width = 0;
    CHECK(PostMessageW(hwnd, MeasurePopup, 0, 0));
    CHECK(!TrackPopupMenuEx(menu, 0x100, 30, 50, hwnd, 0));
    CHECK(measured_width > 0 && RemoveMenu(menu, 301, 0));
    measuring = 0;
    return measured_width;
}

static void check_breaks(Create create, Create popup, Query destroy) {
    if (inset_x != 3) CHECK(LoadLibraryW(L"uxtheme.dll"));
    HANDLE bar = create();
    HANDLE sub[3] = {popup(), popup(), popup()};
    CHECK(bar && sub[0] && sub[1] && sub[2]);
    for (int i = 0; i < 3; ++i) CHECK(AppendMenuW(sub[i], 0, 601 + i, L"&Command"));
    CHECK(AppendMenuW(bar, 0x10, (ULONG_PTR)sub[0], L"&X"));
    CHECK(AppendMenuW(bar, 0x10 | 0x40, (ULONG_PTR)sub[1], L"&Longer tools"));
    CHECK(AppendMenuW(bar, 0x10 | 0x20, (ULONG_PTR)sub[2], L"&Edit"));
    HANDLE hwnd = CreateWindowExW(0, L"MenuTest", L"", 0xc80000, 40, 70, 400, 300, 0, 0, instance, 0);
    CHECK(hwnd);
    long client[4], tabs[3][4];
    CHECK(GetClientRect(hwnd, client));
    long bare = client[3] - client[1];
    CHECK(SetMenu(hwnd, bar) && DrawMenuBar(hwnd));
    CHECK(DefWindowProcW(hwnd, 0x86, 1, 0));
    for (int i = 0; i < 3; ++i) CHECK(GetMenuItemRect(hwnd, bar, i, tabs[i]));
    CHECK(tabs[0][0] == tabs[1][0] && tabs[1][1] == tabs[0][3]);
    CHECK(tabs[2][0] == tabs[0][0] && tabs[2][1] == tabs[1][3]);
    long w0 = tabs[0][2] - tabs[0][0], w1 = tabs[1][2] - tabs[1][0], w2 = tabs[2][2] - tabs[2][0];
    CHECK(w1 > w2 && w2 > w0);
    long row = tabs[0][3] - tabs[0][1];
    CHECK(GetClientRect(hwnd, client) && bare - client[3] == 3 * row + 1);
    for (int i = 0; i < 3; ++i) {
        MenuPoint pt = {tabs[i][0], tabs[i][1]};
        CHECK(MenuItemFromPoint(hwnd, bar, pt) == i);
        CHECK(DefWindowProcW(hwnd, 0x84, 0, point(pt.x, pt.y)) == 5);
    }
    CHECK(MenuItemFromPoint(hwnd, bar, (MenuPoint){tabs[0][2], tabs[0][1]}) == -1);
    CHECK(PostMessageW(hwnd, 0x100, 'C', 0));
    DefWindowProcW(hwnd, 0xa1, 5, point(tabs[2][0], tabs[2][1]));
    ULONG_PTR msg[6];
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1) && msg[2] == 603);
    CHECK(RemoveMenu(bar, 1, 0x400) && destroy(sub[1]) && DrawMenuBar(hwnd));
    CHECK(GetClientRect(hwnd, client) && bare - client[3] == 2 * row + 1);
    CHECK(GetMenuItemRect(hwnd, bar, 1, tabs[2]) && tabs[2][1] == tabs[0][3]);
    struct { int count, flag, line, first; } cases[3] =
        {{4, 0x20, 1, 0}, {5, 0x40, 0, 0}, {3, 0x20, 0, 1}};
    for (int c = 0; c < 3; ++c) {
        HANDLE menu = popup();
        CHECK(menu);
        CHECK(AppendMenuW(menu, cases[c].first ? cases[c].flag : 0, 401, L"&Alpha"));
        CHECK(AppendMenuW(menu, 0, 402, L"&Beta"));
        CHECK(AppendMenuW(menu, cases[c].first ? 0x40 : cases[c].flag, 403, L"&Second long"));
        if (cases[c].count > 3) CHECK(AppendMenuW(menu, 0, 404, L"&Gamma"));
        if (cases[c].count > 4) CHECK(AppendMenuW(menu, 0, 405, L"&Delta"));
        break_popup = menu; break_count = cases[c].count;
        break_line = cases[c].line;
        break_draws = break_init = break_themed = 0;
        CHECK(SetTimer(hwnd, 51, 20, 0));
        CHECK(TrackPopupMenuEx(menu, 0x100, 30, 50, hwnd, 0) == 403);
        if (inset_x != 3) {
            CHECK(break_init);
            CHECK(break_themed ? break_draws >= break_count : !break_draws);
        }
        CHECK(destroy(menu));
    }
    HANDLE keys = popup();
    CHECK(keys);
    CHECK(AppendMenuW(keys, 0, 401, L"&Alpha"));
    CHECK(AppendMenuW(keys, 0, 402, L"&Beta"));
    CHECK(AppendMenuW(keys, 0x20, 403, L"&Second long"));
    CHECK(AppendMenuW(keys, 0, 404, L"&Gamma"));
    // VK_DOWN selects the first column, VK_RIGHT the first item of the next,
    // and Enter confirms it; one more VK_DOWN reaches the second row there.
    CHECK(PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 39, 0) &&
          PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(keys, 0x100, 30, 50, hwnd, 0) == 403);
    CHECK(PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 39, 0) &&
          PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(keys, 0x100, 30, 50, hwnd, 0) == 404);
    CHECK(destroy(keys));
    CHECK(DestroyWindow(hwnd));
}
static void check_owner_draw(Create create, Create popup, Query destroy, Query count) {
    HANDLE hwnd = CreateWindowExW(0, L"MenuTest", L"", 0xc80000, 0, 0, 400, 300, 0, 0, instance, 0);
    CHECK(hwnd);
    od_test = 1;
    HANDLE menu = popup();
    CHECK(menu && AppendMenuW(menu, 0x100, 501, L"Owner one"));
    CHECK(AppendMenuW(menu, 0, 502, L"Callback"));
    CHECK(AppendMenuW(menu, 0, 503, L"Plain"));
    od_info(menu, 501, 0, 0x100, 0); // MFT_OWNERDRAW
    od_info(menu, 502, 1, 0, 1); // HBMMENU_CALLBACK only
    MenuItemInfo info;
    test_zero(&info, sizeof(info));
    info.size = sizeof(info);
    info.mask = 0x10 | 0x20;
    CHECK(GetMenuItemInfoW(menu, 501, 0, &info) && (info.type & 0x100) && info.data == od_data[0]);
    test_zero(&info, sizeof(info));
    info.size = sizeof(info);
    info.mask = 0x100 | 0x20 | 0x80;
    CHECK(GetMenuItemInfoW(menu, 502, 0, &info) && info.data == od_data[1] && info.bitmap == (HANDLE)-1);
    od_menu = menu;
    od_reset();
    CHECK(SetTimer(hwnd, 53, 20, 0));
    CHECK(!TrackPopupMenuEx(menu, 0x100, 30, 50, hwnd, 0));
    CHECK(destroy(menu));
    HANDLE bar = create();
    HANDLE sub = popup();
    CHECK(bar && sub && AppendMenuW(sub, 0, 901, L"Sub"));
    CHECK(AppendMenuW(bar, 0x10, (ULONG_PTR)sub, L"Plain"));
    CHECK(AppendMenuW(bar, 0x100, 601, L"Bar one"));
    CHECK(AppendMenuW(bar, 0, 602, L"Bar callback"));
    od_info(bar, 601, 2, 0x100, 0);
    od_info(bar, 602, 3, 0, 1);
    CHECK(SetMenuDefaultItem(bar, 601, 0) && GetMenuDefaultItem(bar, 1, 0) == 1);
    CHECK(SetMenuDefaultItem(bar, 2, 1) && GetMenuDefaultItem(bar, 0, 0) == 602);
    CHECK(SetMenuDefaultItem(bar, -1, 0) && GetMenuDefaultItem(bar, 0, 0) == (DWORD)-1);
    CHECK(SetMenuDefaultItem(bar, 601, 0) && EnableMenuItem(bar, 601, 3) == 0);
    CHECK(GetMenuDefaultItem(bar, 0, 0) == (DWORD)-1 && GetMenuDefaultItem(bar, 0, 1) == 601);
    od_menu = bar;
    od_reset();
    CHECK(SetMenu(hwnd, bar) && DrawMenuBar(hwnd));
    CHECK(DefWindowProcW(hwnd, 0x86, 1, 0));
    long r[4];
    CHECK(GetMenuItemRect(hwnd, bar, 1, r));
    if (!od_uah_accepted) CHECK(r[3] - r[1] == 19);
    CHECK(GetMenuItemRect(hwnd, bar, 2, r));
    if (!od_uah_accepted) CHECK(r[3] - r[1] == 19);
    CHECK(od_measured[2] && od_measured[3] && od_drawn[2] && od_drawn[3]);
    CHECK((od_state[2] & 0x26) == 0x26);
    CHECK(HiliteMenuItem(hwnd, bar, 602, 0x80) && (od_state[3] & 1));
    info.mask = 1;
    CHECK(GetMenuItemInfoW(bar, 602, 0, &info) && (info.state & 0x80));
    CHECK(HiliteMenuItem(hwnd, bar, 2, 0x400) && !(od_state[3] & 1));
    if (od_uah_accepted)
        CHECK(od_uah_measured[2] && od_uah_measured[3] && od_uah_drawn[2] && od_uah_drawn[3]);
    HANDLE dc = GetWindowDC(hwnd);
    CHECK(dc && GetMenuItemRect(hwnd, bar, 1, r));
    CHECK(GetPixel(dc, middle(r[0], r[2]), middle(r[1], r[3])) == od_colors[2]);
    CHECK(ReleaseDC(hwnd, dc));
    CHECK(SetMenu(hwnd, 0));
    CHECK(destroy(bar));
    for (int mut = 1; mut <= 2; ++mut) {
        HANDLE m = popup();
        CHECK(m && AppendMenuW(m, 0x100, 501, L"Owner one"));
        CHECK(AppendMenuW(m, 0, 502, L"Callback"));
        CHECK(AppendMenuW(m, 0, 503, L"Plain"));
        od_info(m, 501, 0, 0x100, 0);
        od_info(m, 502, 1, 0, 1);
        od_menu = m;
        od_reset();
        od_mutate = mut;
        if (mut == 1) CHECK(PostMessageW(hwnd, 0x100, 27, 0));
        CHECK(!TrackPopupMenuEx(m, 0x100, 30, 50, hwnd, 0));
        od_mutate = 0;
        if (mut == 1) CHECK(count(m) == 2 && !od_drawn[1]);
        else CHECK(od_mutated && !od_drawn[1] && count(m) == 3);
        CHECK(destroy(m));
    }
    od_test = 0;
    CHECK(DestroyWindow(hwnd));
}

// A GUI worker can be the first thread to map USER32's language resources
// after the process entry thread has exited.
static DWORD __stdcall worker_menu(void* initial) {
    CHECK(WaitForSingleObject(initial, 5000) == WAIT_OBJECT_0 && CloseHandle(initial));
    register_class(L"MenuWorker", proc);
    HANDLE hwnd = CreateWindowExW(0, L"MenuWorker", L"", 0xcf0000, 0, 0, 400, 300, 0, 0, instance, 0);
    CHECK(hwnd);
    HANDLE menu = GetSystemMenu(hwnd, 0);
    WORD label[128];
    CHECK(menu && GetMenuStringW(menu, 0xf060, label, 128, 0) > 0);
    CHECK(DestroyWindow(hwnd));
    test_out("worker menu ok\n");
    ExitProcess(0);
}

void mainCRTStartup(void) {
    for (const WORD* p = GetCommandLineW(); *p; ++p) {
        if (*p != ' ' || !same_text(p + 1, L"--worker")) continue;
        HANDLE process = GetCurrentProcess(), initial;
        CHECK(DuplicateHandle(process, (HANDLE)-2, process, &initial, 0x100000, 0, 0));
        HANDLE worker = CreateThread(0, 0, worker_menu, initial, 0, 0);
        CHECK(worker && CloseHandle(worker));
        ExitThread(0);
    }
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
    HANDLE other = popup();
    CHECK(other && AppendMenuW(replacement, 0x10, (ULONG_PTR)b, L"Child"));
    CHECK(!AppendMenuW(other, 0x10, (ULONG_PTR)b, L"Duplicate"));
    CHECK(!AppendMenuW(b, 0x10, (ULONG_PTR)replacement, L"Cycle"));
    MenuInfo info = {sizeof(info), 0x8000001f, 0x84000000, 240, GetSysColorBrush(5), 42, 0x123456789abcdef0ULL};
    CHECK(info.background);
    CHECK(SetMenuInfo(replacement, &info));
    CHECK(SetMenuContextHelpId(b, 87) && GetMenuContextHelpId(replacement) == 42);
    MenuInfo result = {sizeof(result), 31};
    CHECK(GetMenuInfo(b, &result));
    CHECK(result.style == info.style && result.height == 240 && result.background == info.background);
    CHECK(result.help == 87 && result.data == info.data);
    CHECK(RemoveMenu(replacement, 0, 0x400) && AppendMenuW(other, 0x10, (ULONG_PTR)b, L"Moved"));
    CHECK(GetMenuContextHelpId(b) == 87 && !destroy(b));
    CHECK(RemoveMenu(other, 0, 0x400) && destroy(other));
    CHECK(destroy(replacement) && destroy(b));
    CHECK(!valid(replacement) && !valid(b));
    register_class(L"MenuTest", proc);
    HANDLE bar = LoadMenuW(instance, (const WORD*)100);
    CHECK(bar && count(bar) == 2);
    HANDLE file = GetSubMenu(bar, 0);
    CHECK(file && count(file) == 4 && GetMenuItemID(file, 0) == 101);
    WORD label[32];
    CHECK(GetMenuStringW(file, 101, label, 32, 0) == 5 && same_text(label, L"&Open"));
    CHECK(EnableMenuItem(bar, 101, 3) == 0);
    CHECK(CheckMenuItem(file, 103, 8) == 0 && CheckMenuItem(file, 103, 0) == 8);
    CHECK(AppendMenuW(file, 0, 104, L"Extra"));
    CHECK(RemoveMenu(file, 104, 0) && count(file) == 4);
    // A missing command is not a position, even when its ID is a valid index.
    CHECK(!RemoveMenu(file, 1, 0));
    CHECK(InsertMenuW(file, 1, 0, 1, L"Last") && GetMenuItemID(file, 4) == 1);
    CHECK(InsertMenuW(bar, 103, 0, 104, L"Before exit"));
    CHECK(GetMenuItemID(file, 3) == 104 && GetMenuItemID(file, 4) == 103);
    CHECK(RemoveMenu(file, 104, 0) && RemoveMenu(file, 1, 0));
    for (const WORD* p = GetCommandLineW(); *p; ++p) {
        if (*p == ' ' && same_text(p + 1, L"--interactive")) interactive = 1;
        if (*p == ' ' && (same_text(p + 1, L"--pixels") || same_text(p + 1, L"--pixels-dark"))) {
            pixel_test = 1;
            dark = same_text(p + 1, L"--pixels-dark");
        }
        if (*p == ' ' && same_text(p + 1, L"--aero")) {
            inset_x = 5;
            inset_y = 2;
        }
        if (*p == ' ' && (same_text(p + 1, L"--breaks") || same_text(p + 1, L"--breaks --aero"))) breaks = 1;
    }
    if (breaks) {
        check_breaks(create, popup, destroy);
        test_out("user_menu breaks ok\n");
        ExitProcess(0);
    }
    if (!interactive && !pixel_test) {
        if (inset_x != 3) CHECK(LoadLibraryW(L"uxtheme.dll"));
        HANDLE host = CreateWindowExW(0, L"MenuTest", L"", 0xc80000, 0, 0, 400, 300, 0, 0, instance, 0);
        CHECK(host && DefWindowProcW(host, 0x86, 1, 0));
        image_menu = popup();
        DWORD bits[64];
        for (int i = 0; i < 64; ++i) bits[i] = 0xff561234;
        HANDLE red = CreateBitmap(8, 8, 1, 32, bits);
        for (int i = 0; i < 64; ++i) bits[i] = 0xff341256;
        HANDLE blue = CreateBitmap(8, 8, 1, 32, bits);
        MenuInfo bg = {sizeof(bg), 2, 0, 0, CreateSolidBrush(0x246813)};
        CHECK(red && blue && bg.background && SetMenuInfo(image_menu, &bg));
        for (int i = 0; i < 3; ++i) {
            CHECK(AppendMenuW(image_menu, i == 1 ? 8 : 0, 701 + i, L"Bitmap"));
            MenuItemInfo row = {sizeof(row), i ? 8 : 0x80};
            row.bitmap = row.checked = red;
            row.unchecked = blue;
            CHECK(SetMenuItemInfoW(image_menu, i, 1, &row));
        }
        CHECK(PostMessageW(host, 0x8009, 0, 0));
        CHECK(!TrackPopupMenuEx(image_menu, 0x100, 30, 50, host, 0));
        CHECK(destroy(image_menu) && DestroyWindow(host));
        image_menu = 0;
        CHECK(DeleteObject(red) && DeleteObject(blue) && DeleteObject(bg.background));
    }
    if (!pixel_test && !interactive) check_owner_draw(create, popup, destroy, count);
    if (pixel_test) {
        CHECK(SetProcessDPIAware() && LoadLibraryW(L"uxtheme.dll"));
        if (dark) {
            // Opt this process into dark mode explicitly; the menu paint
            // must follow the guest policy, not the session palette.
            unsigned (*prefer)(unsigned) = (unsigned (*)(unsigned))GetProcAddress(
                GetModuleHandleA("uxtheme.dll"), (const char*)135);
            CHECK(prefer && prefer(2) == 0); // ForceDark, previous mode Default.
        }
        // Like Notepad, replace the extended style before activation.
        HANDLE framed = CreateWindowExW(0, L"MenuTest", L"", 0xcf0000, 0, 0, 400, 300, 0,
                                        LoadMenuW(instance, (const WORD*)100), instance, 0);
        CHECK(framed && (SetWindowLongW(framed, -20, 0x10) & 0x100));
        CHECK((GetWindowLongW(framed, -20) & 0x110) == 0x110);
        CHECK(DefWindowProcW(framed, 0x86, 1, 0) && bar_draws);
        int before = bar_draws;
        CHECK(PostMessageW(framed, DismissBar, 0, 0));
        DefWindowProcW(framed, 0xa1, 5, point(13, 58));
        CHECK(bar_draws > before && !GetCapture() && DestroyWindow(framed));
        HANDLE host = CreateWindowExW(0, L"MenuTest", L"", 0xc00000, 0, 0, 400, 300, 0, bar, instance, 0);
        // The widest caption and shortcut belong to different rows.
        CHECK(RemoveMenu(file, 103, 0) && AppendMenuW(file, 0, 103, L"E&xit\tAlt+F4"));
        CHECK(host && CheckMenuItem(file, 101, 8) == 0 && SetTimer(host, 46, 20, 0));
        check_bar_pixels(host, bar);
        CHECK(!TrackPopupMenuEx(file, 0x100, 30, 50, host, 0) && !pixel_test);
        CHECK(columns[0] && columns[2] && columns[3] && row_heights[1] < row_heights[0]);
        CHECK(DestroyWindow(host));
        test_out("menu pixels ok\n");
        ExitProcess(0);
    }
    if (interactive) {
        CHECK(CheckMenuItem(file, 103, 8) == 0);
        HANDLE host = CreateWindowExW(0, L"MenuTest", L"Menu tracking - Esc to exit", 0x10cf0000,
                                      180, 170, 520, 330, 0, bar, instance, 0);
        CHECK(host);
        child = CreateWindowExW(0, L"MenuTest", L"", WS_CHILD | 0x10000000,
                                300, 100, 120, 80, host, 0, instance, 0);
        CHECK(child);
        ULONG_PTR event[6];
        while (GetMessageW(event, 0, 0, 0) > 0) {
            if (event[1] == 0x100 && event[2] == 27) { CHECK(DestroyWindow(host)); break; }
            TranslateMessage(event);
            DispatchMessageW(event);
        }
        test_out("user_menu ok\n");
        ExitProcess(0);
    }
    char_menu = popup();
    HANDLE hook = SetWindowsHookExW(-1, menu_filter, 0, GetCurrentThreadId());
    HANDLE target = CreateWindowExW(0, L"MenuTest", L"", 0xc80000, 0, 0, 400, 300, 0, 0, instance, 0);
    MenuInfo bypos = {sizeof(bypos), 16, 0x08000000};
    CHECK(target && hook && char_menu && SetMenuInfo(char_menu, &bypos));
    CHECK(AppendMenuW(char_menu, 0, 700, L"One") && AppendMenuW(char_menu, 0, 700, L"Two"));
    CHECK(PostMessageW(target, 0x100, 27, 0) && PostMessageW(target, 0x102, 0x4e2d, 0));
    CHECK(PostMessageW(target, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(char_menu, 0, 20, 20, target, 0));
    ULONG_PTR notice[6];
    CHECK(filtered_keys == 1 && menu_chars == 1 && UnhookWindowsHookEx(hook));
    CHECK(PeekMessageW(notice, target, 0x126, 0x126, 1) && notice[2] == 1 && (HANDLE)notice[3] == char_menu);
    CHECK(PostMessageW(target, 0x100, 'X', 0));
    CHECK(TrackPopupMenuEx(char_menu, 0x100, 20, 20, target, 0) == 700 && menu_chars == 2);
    CHECK(!PeekMessageW(notice, target, 0x126, 0x126, 1) && DestroyWindow(target) && destroy(char_menu));
    char_menu = 0;
    HANDLE narrow = create();
    CHECK(narrow && AppendMenuW(narrow, 0, 801, L"First column") && AppendMenuW(narrow, 0, 802, L"Second column"));
    HANDLE sizing = CreateWindowExW(0, L"MenuTest", L"", 0xc80000, 0, 0, 400, 300, 0, narrow, instance, 0);
    long wide[4], small[4], row1[4], row2[4];
    CHECK(sizing && GetClientRect(sizing, wide));
    CHECK(SetWindowPos(sizing, 0, 0, 0, 123, 300, 0x16));
    CHECK(GetMenuItemRect(sizing, narrow, 0, row1) && GetMenuItemRect(sizing, narrow, 1, row2));
    CHECK(row1[3] == row2[1] && row1[0] == row2[0]);
    CHECK(GetClientRect(sizing, small) && small[3] + row1[3] - row1[1] == wide[3]);
    CHECK(SetWindowPos(sizing, 0, 0, 0, 400, 300, 0x16));
    CHECK(GetMenuItemRect(sizing, narrow, 1, row2) && row2[1] == row1[1]);
    CHECK(GetClientRect(sizing, small) && small[3] == wide[3]);
    tall_menu = popup();
    MenuInfo limit = {sizeof(limit), 1, 0, 96};
    CHECK(tall_menu && SetMenuInfo(tall_menu, &limit));
    for (int i = 0; i < 12; ++i) CHECK(AppendMenuW(tall_menu, 0, 820 + i, L"Scrolling"));
    long params[] = {20, 100, 100, 220, 180};
    CHECK(PostMessageW(sizing, 0x800a, 0, 0) && PostMessageW(sizing, 0x20a, 0xff880000, 0));
    CHECK(PostMessageW(sizing, 0x800a, 1, 0) && PostMessageW(sizing, 0x100, 35, 0));
    CHECK(PostMessageW(sizing, 0x800a, 2, 0) && PostMessageW(sizing, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(tall_menu, 0x100, 120, 120, sizing, params) == 831);
    CHECK(destroy(tall_menu) && DestroyWindow(sizing));
    tall_menu = 0;
    HANDLE hwnd = CreateWindowExW(0, L"MenuTest", L"", 0xc80000, 0, 0, 400, 300, 0, bar, instance, 0);
    CHECK(hwnd && GetMenu(hwnd) == bar);
    long attached[4], detached[4];
    CHECK(GetClientRect(hwnd, attached));
    CHECK(SetMenu(hwnd, 0) && !GetMenu(hwnd));
    CHECK(GetClientRect(hwnd, detached) && detached[3] > attached[3]);
    CHECK(SetMenu(hwnd, bar) && GetMenu(hwnd) == bar);
    long first[4], second[4];
    CHECK(GetMenuItemRect(hwnd, bar, 0, first) && GetMenuItemRect(hwnd, bar, 1, second));
    CHECK(first[0] < first[2] && first[2] == second[0] && first[1] == second[1]);
    CHECK(!GetMenuItemRect(hwnd, bar, 2, second));
    // Unlike posted keys, timers run only after the popup's WM_PAINT
    // has been consumed. An unvalidated popup starves this dismissal.
    CHECK(SetTimer(hwnd, 42, 20, 0));
    CHECK(!TrackPopupMenuEx(file, 0x100, 30, 50, hwnd, 0));
    CHECK(timed_out);
    // Compare visible text, not UTF-16 length or the popup's minimum width.
    HANDLE probe = popup();
    CHECK(probe);
#define MENU_PREFIX L"中文菜单测量中文菜单测量中文菜单测量中文菜单测量"
    long plain = popup_width(hwnd, probe, MENU_PREFIX L"Open");
    long escaped = popup_width(hwnd, probe, MENU_PREFIX L"&&Open");
    CHECK(plain == popup_width(hwnd, probe, MENU_PREFIX L"&Open"));
    CHECK(escaped > plain && escaped == popup_width(hwnd, probe, MENU_PREFIX L"&&&Open"));
    CHECK(plain > popup_width(hwnd, probe, L"iiiiiiiiiiiiiiiiiiiiiiiiOpen"));
#undef MENU_PREFIX
    CHECK(destroy(probe));
    HANDLE views = popup();
    CHECK(views && AppendMenuW(views, 0, 301, L"&Large icons"));
    CHECK(AppendMenuW(views, 3, 302, L"&Locked"));
    CHECK(AppendMenuW(views, 0, 303, L"&List"));
    CHECK(AppendMenuW(views, 0x800, 0, 0));
    CHECK(AppendMenuW(views, 0, 304, L"&Details"));
    CHECK(CheckMenuRadioItem(views, 301, 303, 301, 0));
    CHECK(PostMessageW(hwnd, 0x100, 'L', 0) && PostMessageW(hwnd, 0x100, 'L', 0));
    CHECK(PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(views, 0x102, 30, 50, hwnd, 0) == 303);
    CHECK(CheckMenuRadioItem(views, 301, 303, 303, 0));
    CHECK(PostMessageW(hwnd, 0x100, 'L', 0) && PostMessageW(hwnd, 0x100, 27, 0));
    CHECK(!TrackPopupMenuEx(views, 0x102, 30, 50, hwnd, 0));
    CHECK(CheckMenuItem(views, 303, 0) == 8 && CheckMenuItem(views, 301, 0) == 0);
    CHECK(destroy(views));
    HANDLE edit = GetSubMenu(bar, 1);
    CHECK(PostMessageW(hwnd, 0x100, 'Z', 0) && PostMessageW(hwnd, 0x100, 'I', 0));
    CHECK(TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0) == 202);
    for (int key = 27; key <= 37; key += 10) { // Escape and Left return one level
        CHECK(PostMessageW(hwnd, 0x100, 'Z', 0) && PostMessageW(hwnd, 0x100, key, 0));
        CHECK(PostMessageW(hwnd, 0x100, 'C', 0));
        CHECK(TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0) == 201);
    }
    CHECK(PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(file, 0x100, 30, 50, hwnd, 0) == 103);
    CHECK(initialized && !command);
    CHECK(PostMessageW(hwnd, 0x100, 27, 0));
    CHECK(!TrackPopupMenuEx(file, 0x100, 30, 50, hwnd, 0));
    CHECK(PostMessageW(hwnd, 0x100, 40, 0) && PostMessageW(hwnd, 0x100, 13, 0));
    CHECK(TrackPopupMenuEx(file, 0, 30, 50, hwnd, 0));
    ULONG_PTR msg[6];
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 103);
    command = 0;
    // The first nonclient message initializes UxTheme on this hidden window.
    // Query the new edge and hit the last pixel of the first tab.
    CHECK(DefWindowProcW(hwnd, 0x86, 1, 0));
    CHECK(GetMenuItemRect(hwnd, bar, 0, first));
    CHECK(PostMessageW(hwnd, ClickExit, 0, 0));
    DefWindowProcW(hwnd, 0xa1, 5, point(first[2] - 1, middle(first[1], first[3])));
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 103);
    command = 0;
    CHECK(PostMessageW(hwnd, 0x100, 'C', 0));
    DefWindowProcW(hwnd, 0x112, 0xf100, 'e');
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 201);
    dynamic = edit;
    CHECK(PostMessageW(hwnd, 0x100, 'C', 0) && PostMessageW(hwnd, 0x100, 'O', 0));
    CHECK(TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0) == 204);
    CHECK(sequence == 6 && checked);
    dynamic = 0;
    CHECK(RemoveMenu(edit, 204, 0) && EnableMenuItem(edit, 201, 0) == 3);
    hover_menu = GetSubMenu(edit, 1);
    hover = 1;
    CHECK(SetTimer(hwnd, 43, 20, 0));
    CHECK(TrackPopupMenuEx(edit, 0x102, 30, 50, hwnd, 0) == 202);
    CHECK(hover == 2 && !IsWindow(captured) && !GetCapture());
    hover = 0;
    CHECK(SetTimer(hwnd, 44, 20, 0));
    CHECK(!TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0));
    CHECK(GetCapture() == hwnd && !IsWindow(captured) && ReleaseCapture());
    SetActiveWindow(hwnd);
    CHECK(SetTimer(hwnd, 45, 20, 0));
    CHECK(!TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0));
    CHECK(!GetCapture() && !IsWindow(captured));
    // Shell context menus can send notifications to a hidden window while
    // a different, visible window on the same thread owns activation.
    HANDLE anchor = CreateWindowExW(0, L"MenuTest", L"anchor", 0x10c80000, 0, 0, 400, 300, 0, 0, instance, 0);
    CHECK(anchor);
    SetActiveWindow(anchor);
    CHECK(SetTimer(anchor, 45, 20, 0));
    CHECK(!TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0));
    CHECK(!GetCapture() && !IsWindow(captured) && DestroyWindow(anchor));
    child = create_window(L"MenuTest", L"child", hwnd);
    // An already queued client press must outlive the menu loop in place,
    // ahead of its release, even when no popup has captured the pointer yet.
    CHECK(PostMessageW(child, 0x201, 1, point(10, 20)) && PostMessageW(child, 0x202, 0, point(10, 20)));
    DefWindowProcW(hwnd, 0x112, 0xf100, 0);
    CHECK(PeekMessageW(msg, child, 0x200, 0x206, 1) && msg[1] == 0x201 && msg[2] == 1 && msg[3] == point(10, 20));
    CHECK(PeekMessageW(msg, child, 0x200, 0x206, 1) && msg[1] == 0x202);
    CHECK(!PeekMessageW(msg, child, 0x200, 0x206, 1));
    CHECK(PostMessageW(hwnd, 0xa1, 20, point(380, 17)));
    CHECK(PostMessageW(hwnd, 0xa2, 20, point(380, 17)));
    CHECK(!TrackPopupMenuEx(edit, 0x100, 30, 50, hwnd, 0));
    CHECK(!GetCapture() && !close_requests);
    // Removing a nonclient press calls the window procedure synchronously.
    CHECK(!PeekMessageW(msg, hwnd, 0xa1, 0xa1, 1) && close_requests == 1);
    DefWindowProcW(child, 0x205, 0, (20 << 16) | 10);
    long origin[2] = {0};
    CHECK(ClientToScreen(child, origin));
    CHECK(context_target == child && context_point == point(origin[0] + 10, origin[1] + 20));
    DefWindowProcW(child, 0x101, 0x5d, 0);
    CHECK(context_point == -1);
    BYTE keys[256] = {0};
    keys[16] = 128;
    CHECK(SetKeyboardState(keys));
    context_target = 0;
    DefWindowProcW(child, 0x100, 121, 0);
    CHECK(context_target == child && context_point == -1);
    keys[16] = 0;
    CHECK(SetKeyboardState(keys));
    for (int alt = 0; alt <= 1; ++alt) {
        DefWindowProcW(child, alt ? 0x104 : 0x100, alt ? 18 : 121, 0);
        CHECK(PostMessageW(hwnd, 0x100, 39, 0) && PostMessageW(hwnd, 0x100, 40, 0));
        CHECK(PostMessageW(hwnd, 0x100, 35, 0) && PostMessageW(hwnd, 0x100, 39, 0));
        CHECK(PostMessageW(hwnd, 0x100, 'I', 0));
        DefWindowProcW(child, alt ? 0x105 : 0x101, alt ? 18 : 121, 0);
        CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
        DispatchMessageW(msg);
        CHECK(command == 202);
    }
    CHECK(PostMessageW(hwnd, 0x100, 'C', 0));
    DefWindowProcW(child, 0x106, 'e', 0);
    CHECK(PeekMessageW(msg, hwnd, 0x111, 0x111, 1));
    DispatchMessageW(msg);
    CHECK(command == 201);
    HANDLE system = GetSystemMenu(hwnd, 0);
    CHECK(system && system != bar && system == GetSystemMenu(hwnd, 0));
    CHECK(GetMenuItemID(system, 0) == 0xf120 && GetMenuItemID(system, 6) == 0xf060);
    // Compare the complete labels, including mnemonic markers and shortcuts,
    // with the current UI language rather than assuming an English menu.
    HANDLE template_bar = LoadMenuW(user, (const WORD*)16);
    HANDLE reference = GetSubMenu(template_bar, 0);
    CHECK(reference && reference != system && count(system) == count(reference));
    WORD expected[128], actual[128], close_key = 0;
    for (int i = 0; i < count(reference); ++i) {
        DWORD id = GetMenuItemID(reference, i);
        CHECK(GetMenuItemID(system, i) == id);
        if (!id) continue;
        CHECK(GetMenuStringW(reference, id, expected, 128, 0) > 0);
        CHECK(GetMenuStringW(system, id, actual, 128, 0) > 0 && same_text(actual, expected));
        if (id == 0xf060) {
            for (int j = 0; expected[j] && expected[j] != '\t'; ++j)
                if (expected[j] == '&') { close_key = expected[j + 1]; break; }
        }
    }
    CHECK(destroy(template_bar) && valid(system));
    CHECK(EnableMenuItem(system, 0xf030, 3) == 3); // No WS_MAXIMIZEBOX.
    CHECK(close_key && PostMessageW(hwnd, 0x100, close_key, 0));
    DefWindowProcW(child, 0x106, ' ', 0);
    CHECK(close_requests == 2 && !GetCapture() && GetMenu(hwnd) == bar);
    CHECK(!GetSystemMenu(hwnd, 1) && !valid(system));
    system = GetSystemMenu(hwnd, 0);
    CHECK(system && PostMessageW(hwnd, 0x100, 27, 0));
    DefWindowProcW(hwnd, 0xa5, 2, point(43, 18));
    CHECK(close_requests == 2 && !GetCapture());
    CHECK(DestroyWindow(hwnd) && !valid(bar) && !valid(file));
    CHECK(!valid(system));
    WNDCLASSEXW wc;
    test_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.hInstance = instance;
    wc.lpszClassName = L"ClassMenu";
    wc.lpszMenuName = (const WORD*)100;
    wc.lpfnWndProc = proc;
    CHECK(RegisterClassExW(&wc));
    hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0xc00000, 0, 0, 400, 300, 0, 0, instance, 0);
    CHECK(hwnd && count(GetMenu(hwnd)) == 2);
    CHECK(DestroyWindow(hwnd));
    test_out("user_menu ok\n");
    ExitProcess(0);
}
