#include "user_window.h"
#include "animated_cursor.h"

#define WS_OVERLAPPEDWINDOW 0x00cf0000u
#define WS_VISIBLE 0x10000000u
#define WS_CLIPCHILDREN 0x02000000u
#define WS_CAPTION 0x00c00000u
#define WS_SYSMENU 0x00080000u
#define WS_EX_TOOLWINDOW 0x80u
#define WM_PAINT 0x0f
#define WM_CLOSE 0x10
#define WM_QUIT 0x12
#define WM_KEYDOWN 0x100
#define WM_LBUTTONDOWN 0x201
#define PATCOPY 0x00f00021u
#define PM_REMOVE 1

typedef struct { long left, top, right, bottom; } RECT;
typedef struct {
    HANDLE dc;
    BOOL erase;
    RECT rect;
    BOOL restore, inc_update;
    unsigned char reserved[32];
} PAINTSTRUCT;
typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wp;
    LONG_PTR lp;
    DWORD time;
    long x, y;
    DWORD private_data;
} MSG;

__declspec(dllimport) const WORD* GetCommandLineW(void);
__declspec(dllimport) HANDLE LoadCursorW(HANDLE, const WORD*);
__declspec(dllimport) HANDLE SetCursor(HANDLE);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetClientRect(HANDLE, RECT*);
__declspec(dllimport) BOOL GetWindowRect(HANDLE, RECT*);
__declspec(dllimport) BOOL ClientToScreen(HANDLE, long*);
__declspec(dllimport) BOOL ShowWindow(HANDLE, int);
__declspec(dllimport) HANDLE GetWindowDC(HANDLE);
__declspec(dllimport) DWORD GetPixel(HANDLE, int, int);
__declspec(dllimport) DWORD GetSysColor(int);
__declspec(dllimport) HANDLE GetCapture(void);
__declspec(dllimport) HANDLE GetParent(HANDLE);
__declspec(dllimport) BOOL IsChild(HANDLE, HANDLE);
__declspec(dllimport) HANDLE BeginPaint(HANDLE, PAINTSTRUCT*);
__declspec(dllimport) BOOL EndPaint(HANDLE, const PAINTSTRUCT*);
__declspec(dllimport) BOOL InvalidateRect(HANDLE, const RECT*, BOOL);
__declspec(dllimport) BOOL UpdateWindow(HANDLE);
__declspec(dllimport) HANDLE CreateSolidBrush(DWORD);
__declspec(dllimport) HANDLE SelectObject(HANDLE, HANDLE);
__declspec(dllimport) BOOL DeleteObject(HANDLE);
__declspec(dllimport) HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
__declspec(dllimport) HANDLE CreateCursor(HANDLE, int, int, int, int, const void*, const void*);
__declspec(dllimport) BOOL DestroyCursor(HANDLE);
typedef struct { DWORD icon, x, y; HANDLE mask, color; } IconInfo;
__declspec(dllimport) HANDLE CreateIconIndirect(const IconInfo*);
__declspec(dllimport) BOOL PatBlt(HANDLE, int, int, int, int, DWORD);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) BOOL TranslateMessage(const MSG*);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) void PostQuitMessage(int);

static const WORD frame_class[] = L"NtemuFrame", tile_class[] = L"NtemuTile";
static HANDLE frame, dialog, tile;
static unsigned frame_paints, dialog_paints, tile_paints;
static BOOL alternate, clicked;
static BOOL hold_paint, resize_probe, themed, composited;
__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);

static void fill(HANDLE dc, int x, int y, int w, int h, DWORD color) {
    HANDLE brush = CreateSolidBrush(color);
    CHECK(brush);
    HANDLE old = SelectObject(dc, brush);
    CHECK(old);
    CHECK(PatBlt(dc, x, y, w, h, PATCOPY));
    CHECK(SelectObject(dc, old) == brush);
    CHECK(DeleteObject(brush));
}

static void paint(HANDLE hwnd) {
    PAINTSTRUCT ps;
    RECT r;
    HANDLE dc = BeginPaint(hwnd, &ps);
    CHECK(dc && GetClientRect(hwnd, &r));
    int w = r.right, h = r.bottom;
    if (w > 0 && h > 0) {
        if (hwnd == tile) {
            if (hold_paint) {
                // BeginPaint consumed the last dirty bit, but this nested DC
                // must not publish a partially painted resize generation.
                hold_paint = 0;
                HANDLE nested = GetDC(hwnd);
                CHECK(nested);
                fill(nested, 0, 0, w, h, 0xff00ff);
                CHECK(ReleaseDC(hwnd, nested));
                test_out("painting\n");
                DWORD count;
                char ch;
                CHECK(ReadFile(GetStdHandle((DWORD)-10), &ch, 1, &count, 0) && count == 1);
            }
            fill(dc, 0, 0, w, h, clicked ? 0x66ccff : 0xadd735);
            fill(dc, clicked ? w / 2 : 0, 0, w / 2, h, 0x745030);
            ++tile_paints;
        } else if (hwnd == dialog) {
            fill(dc, 0, 0, w, h, 0xeadaca);
            if (w > 32 && h > 32) fill(dc, 16, 16, w - 32, h - 32, 0x704dd9);
            ++dialog_paints;
        } else {
            fill(dc, 0, 0, w, h, alternate ? 0x543d71 : 0x40271c);
            if (w > 48 && h > 48) fill(dc, 24, 24, w - 48, 16, 0x66ccff);
            ++frame_paints;
        }
    }
    CHECK(EndPaint(hwnd, &ps));
}

static void redraw(HANDLE hwnd) {
    CHECK(InvalidateRect(hwnd, 0, 0));
    CHECK(UpdateWindow(hwnd));
}

static unsigned frame_command;
static BOOL intercept;

static LONG_PTR point(int x, int y) {
    return (WORD)x | ((DWORD)(WORD)y << 16);
}

// Hosted caption buttons are hit-tested by win32k before dispatch, not by
// UxTheme's WM_NCHITTEST hook. Check the same geometry as host input.
static int hit_at(HANDLE hwnd, RECT r, int x, int y) {
    LONG_PTR pos = point(r.left+x, r.top+y);
    if (!themed && !composited) return (int)DefWindowProcW(hwnd, 0x84, 0, pos);
    static LONG_PTR (*message_call)(HANDLE, DWORD, ULONG_PTR, LONG_PTR, void*, DWORD, BOOL);
    if (!message_call) message_call = GetProcAddress(GetModuleHandleA("win32u.dll"), "NtUserMessageCall");
    CHECK(message_call);
    return (int)message_call(hwnd, 0x84, 0, pos, 0, 0x29e, 0); // FNID_DEFWINDOWPROC
}

// The DPI-unaware guest sees logical insets, not the visible frame margin.
static void check_geometry(HANDLE hwnd, BOOL maximized) {
    RECT r, c;
    long origin[2] = {0, 0};
    CHECK(GetWindowRect(hwnd, &r) && GetClientRect(hwnd, &c) && ClientToScreen(hwnd, origin));
    int w = r.right-r.left, h = r.bottom-r.top;
    // The fixed palette and sizing frame share the padded caption inset.
    int border = maximized ? 0 : 8, top = border+23;
    CHECK(origin[0] == r.left+border && origin[1] == r.top+top);
    CHECK(!c.left && !c.top && c.right == w-2*border && c.bottom == h-top-border);
    CHECK(hit_at(hwnd, r, border, top) == 1 && hit_at(hwnd, r, w-border-1, h-border-1) == 1);
    CHECK(hit_at(hwnd, r, w, h/2) == 0 && hit_at(hwnd, r, w/2, h) == 0);
    if (maximized) {
        CHECK(hit_at(hwnd, r, 0, 0) == 3 && hit_at(hwnd, r, w/2, 0) == 2);
        CHECK(hit_at(hwnd, r, w-1, 0) == 20 && hit_at(hwnd, r, 0, h-1) == 1);
        CHECK(hit_at(hwnd, r, w-1, top) == 1 && hit_at(hwnd, r, w/2, top-1) == 2);
    }
    if (hwnd == frame && !maximized) {
        CHECK(hit_at(hwnd, r, 0, h/2) == 10 && hit_at(hwnd, r, w-1, h/2) == 11);
        CHECK(hit_at(hwnd, r, w/2, 0) == 12 && hit_at(hwnd, r, w/2, h-1) == 15);
        CHECK(hit_at(hwnd, r, w-1, 0) == 14 && hit_at(hwnd, r, 0, h-1) == 16);
        if (!composited) return;
        CHECK(hit_at(hwnd, r, w-border, 18) == 11);
        CHECK(hit_at(hwnd, r, w-border-23, 1) == 12);
        CHECK(hit_at(hwnd, r, 31, 18) == 3 && hit_at(hwnd, r, 32, 18) == 2);
    } else if (hwnd == dialog) {
        CHECK(hit_at(hwnd, r, 16, 18) == 2); // iconless tool caption
    }
    int right = w - border;
    int width = hwnd == dialog ? 32 : composited ? 46 : themed ? 42 : 20;
    for (int i = 0; i < (hwnd == dialog ? 1 : 3); ++i) {
        int hit = i == 0 ? 20 : 10-i;
        CHECK(hit_at(hwnd, r, right-1, top-1) == hit);
        CHECK(hit_at(hwnd, r, right-width, border) == hit);
        if (maximized) CHECK(hit_at(hwnd, r, right-width, 1) == hit);
        right -= width + (!composited && !themed && !i ? 2 : 0);
    }
    CHECK(hit_at(hwnd, r, right-1, top-1) == 2);
}

static void check_frame(void) {
    RECT r, moved;
    CHECK(GetWindowRect(frame, &r));
    // Default DPI-unaware probe: window coordinates stay at 96 DPI.
    check_geometry(frame, 0);
    if (composited) check_geometry(dialog, 0);
    CHECK(DefWindowProcW(frame, 0x84, 0, point(r.left+2, r.top+2)) == 13);
    CHECK(DefWindowProcW(frame, 0x84, 0, point(r.right-2, r.bottom-2)) == 17);
    CHECK(DefWindowProcW(frame, 0x84, 0, point(r.left+16, r.top+18)) == 3);
    CHECK(DefWindowProcW(frame, 0x84, 0, point(r.left+140, r.top+18)) == 2);
    HANDLE dc = GetWindowDC(frame);
    CHECK(dc && DefWindowProcW(frame, 0x86, 1, 0));
    int sample = composited ? 300 : 8;
    DWORD active = GetPixel(dc, sample, 12);
    if (composited) {
        CHECK(active == 0xf3f3f3);
        CHECK(GetPixel(dc, 8, 31) == 0x40271c);
    } else if (!themed) {
        CHECK(active == GetSysColor(2));
        CHECK(GetPixel(dc, 2, 140) == GetSysColor(15));
    } else {
        CHECK(active != GetSysColor(2) && active != 0xffffffff);
        CHECK(GetPixel(dc, 2, 140) != GetSysColor(15));
    }
    CHECK(GetPixel(dc, 200, 40) == 0x40271c);
    CHECK(DefWindowProcW(frame, 0x86, 0, 0));
    DWORD inactive = GetPixel(dc, sample, 12);
    if (composited) {
        CHECK(inactive == active);
        CHECK(GetPixel(dc, 8, 31) == 0x40271c);
    } else CHECK(themed ? inactive != active : inactive == GetSysColor(3));
    CHECK(ReleaseDC(frame, dc));

    intercept = 1;
    LONG_PTR close = point(r.right-20, r.top+18);
    CHECK(PostMessageW(frame, 0x202, 0, point(100, 100)));
    DefWindowProcW(frame, 0xa1, 20, close);
    CHECK(!frame_command && !GetCapture());
    for (int i = 0; i < 3; ++i) {
        int offset = composited ? 8+23+i*46 : themed ? 29+i*42 : 20+i*21;
        LONG_PTR pos = point(r.right-offset, r.top+18);
        int hit = i == 0 ? 20 : 10-i;
        CHECK(hit_at(frame, r, r.right-r.left-offset, 18) == hit);
        CHECK(PostMessageW(frame, 0xa2, hit, pos));
        DefWindowProcW(frame, 0xa1, hit, pos);
        CHECK(frame_command == (i == 0 ? 0xf060 : i == 1 ? 0xf030 : 0xf020));
        CHECK(!GetCapture());
    }
    DefWindowProcW(frame, 0xa3, 2, 0);
    CHECK(frame_command == 0xf030);
    intercept = 0;
    CHECK(PostMessageW(frame, WM_KEYDOWN, 39, 0) && PostMessageW(frame, WM_KEYDOWN, 13, 0));
    DefWindowProcW(frame, 0x112, 0xf010, 0);
    CHECK(!GetCapture() && GetWindowRect(frame, &moved));
    CHECK(moved.left > r.left && moved.right-r.right == moved.left-r.left);
    CHECK(PostMessageW(frame, WM_KEYDOWN, 40, 0) && PostMessageW(frame, WM_KEYDOWN, 27, 0));
    DefWindowProcW(frame, 0x112, 0xf000, 0);
    CHECK(!GetCapture() && GetWindowRect(frame, &moved) && moved.bottom == r.bottom);
    CHECK(ShowWindow(frame, 3));
    check_geometry(frame, 1);
    redraw(frame);
    CHECK(GetWindowRect(frame, &moved));
    dc = GetWindowDC(frame);
    CHECK(dc && DefWindowProcW(frame, 0x86, 1, 0));
    int w = moved.right-moved.left, h = moved.bottom-moved.top;
    CHECK(GetPixel(dc, 0, 23) == 0x40271c && GetPixel(dc, w-1, 23) == 0x40271c);
    CHECK(GetPixel(dc, 0, h-1) == 0x40271c && GetPixel(dc, w-1, h-1) == 0x40271c);
    CHECK(ReleaseDC(frame, dc));
    CHECK(ShowWindow(frame, 9));
    check_geometry(frame, 0);
}

static HANDLE arrow_cursor, hand_cursor, wait_cursor;

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    switch (msg) {
    case 0x20: // WM_SETCURSOR: clickable child, ordinary client, native frame.
        if (wp == (ULONG_PTR)hwnd && (WORD)lp == 1) {
            SetCursor(hwnd == tile ? (clicked ? wait_cursor : hand_cursor) : arrow_cursor);
            return 1;
        }
        break;
    case 0x7b: // WM_CONTEXTMENU: applications recheck the release through UxTheme.
        if (resize_probe && hwnd == frame) {
            CHECK(wp == (ULONG_PTR)hwnd && !GetCapture());
            CHECK(DefWindowProcW(hwnd, 0x84, 0, lp) == 2);
            test_out("caption menu\n");
            return 0;
        }
        break;
    case 0xa1: // Report real sizing presses without starting a modal drag under Xvfb.
        if (hwnd == frame && composited && resize_probe && wp >= 10 && wp <= 17) {
            char text[] = "hit 10\n";
            text[5] += wp - 10;
            test_out(text);
            return 0;
        }
        break;
    case 0x112:
        if (intercept && hwnd == frame) {
            CHECK(!GetCapture());
            frame_command = wp;
            return 0;
        }
        break;
    case 5: // WM_SIZE
        if (resize_probe && hwnd == frame && tile && (lp & 0xffff) > 480) {
            hold_paint = 1;
            resize_probe = 0;
        }
        break;
    case WM_NCCREATE:
        return 1;
    case WM_PAINT:
        paint(hwnd);
        return 0;
    case WM_KEYDOWN:
        if (wp == 27) {
            CHECK(PostMessageW(frame, WM_CLOSE, 0, 0));
            return 0;
        }
        alternate = !alternate;
        redraw(frame);
        redraw(tile);
        return 0;
    case WM_LBUTTONDOWN:
        if (hwnd == tile) SetCursor(0);
        clicked = !clicked;
        redraw(tile);
        return 0;
    case 0x202: // WM_LBUTTONUP: restore even if the pointer never moved.
        if (hwnd == tile) SetCursor(clicked ? wait_cursor : hand_cursor);
        return 0;
    case WM_CLOSE:
        CHECK(DestroyWindow(hwnd));
        return 0;
    case WM_DESTROY:
        if (hwnd == frame) PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static BOOL bitmap_cursors;
static BOOL animated;

static void create_cursors(void) {
    // Off-centre hotspot at the white cross, with a translucent orange field.
    DWORD pixels[32 * 24];
    unsigned char mask[24 * 4], image[24 * 4];
    for (int y = 0; y < 24; ++y) {
        for (int x = 0; x < 32; ++x) {
            int dx = x - 9, dy = y - 7;
            pixels[y * 32 + x] = (!dx && dy >= -6 && dy <= 6) || (!dy && dx >= -6 && dx <= 6)
                ? 0xffffffff : (x < 2 || x >= 30 || y < 2 || y >= 22) ? 0 : x < 16 ? 0xff0088ff : 0x80ff6600;
        }
        for (int i = 0; i < 4; ++i) {
            mask[y * 4 + i] = y < 2 || y >= 22 || i == 3 ? 0xff : 0;
            image[y * 4 + i] = y >= 5 && y < 19 && i == 1 ? 0xff : 0;
        }
    }
    IconInfo source = {0, 9, 7, CreateBitmap(32, 24, 1, 1, mask), CreateBitmap(32, 24, 1, 32, pixels)};
    hand_cursor = CreateIconIndirect(&source);
    CHECK(hand_cursor && DeleteObject(source.mask) && DeleteObject(source.color));
    wait_cursor = CreateCursor(0, 9, 7, 32, 24, mask, image);
}

static BOOL interactive_mode(void) {
    const WORD* p = GetCommandLineW();
    BOOL quoted = 0;
    while (*p && (quoted || (*p != ' ' && *p != '\t'))) {
        if (*p == '"') quoted = !quoted;
        ++p;
    }
    BOOL interactive = 0;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        const WORD* start = p;
        while (*p && *p != ' ' && *p != '\t') ++p;
        const WORD* end = p;
        if (end-start >= 2 && *start == '"' && end[-1] == '"') ++start, --end;
        WORD arg[32];
        if (end-start >= 32) continue;
        unsigned n = 0;
        while (start != end) arg[n++] = *start++;
        arg[n] = 0;
        if (same_text(arg, L"--interactive")) interactive = 1;
        if (same_text(arg, L"--bitmap-cursors")) bitmap_cursors = 1;
        if (same_text(arg, L"--animated-cursor")) animated = 1;
        if (same_text(arg, L"--resize-probe")) resize_probe = 1;
        if (same_text(arg, L"--aero")) themed = 1;
        if (same_text(arg, L"--composited")) composited = 1;
    }
    return interactive || resize_probe;
}

void mainCRTStartup(void) {
    BOOL interactive = interactive_mode();
    arrow_cursor = LoadCursorW(0, (const WORD*)32512);
    hand_cursor = LoadCursorW(0, (const WORD*)32649);
    wait_cursor = LoadCursorW(0, (const WORD*)32514);
    if (animated) hand_cursor = animated_cursor();
    else if (bitmap_cursors) create_cursors();
    CHECK(arrow_cursor && hand_cursor && wait_cursor);
    register_class(frame_class, proc);
    register_class(tile_class, proc);
    frame = CreateWindowExW(0, frame_class, L"ntemu - press a key or click",
                            WS_VISIBLE | WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                            80, 80, 480, 320, 0, 0, instance, 0);
    CHECK(frame && IsWindow(frame));
    tile = CreateWindowExW(0, tile_class, L"Color tile", WS_VISIBLE | WS_CHILD,
                           24, 64, 240, 120, frame, (HANDLE)101, instance, 0);
    CHECK(tile && GetParent(tile) == frame && IsChild(frame, tile));
    dialog = CreateWindowExW(composited ? WS_EX_TOOLWINDOW : 0, frame_class, L"ntemu - palette",
                             WS_VISIBLE | WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             580, 120, 240, 180, frame, 0, instance, 0);
    CHECK(dialog && GetParent(dialog) == frame && !IsChild(frame, dialog));
    redraw(frame);
    redraw(tile);
    redraw(dialog);
    CHECK(frame_paints && tile_paints && dialog_paints);
    if (!interactive) check_frame();

    unsigned initial_frame = frame_paints, initial_tile = tile_paints;
    if (!interactive) {
        CHECK(PostMessageW(frame, WM_KEYDOWN, 'A', 1));
        CHECK(PostMessageW(tile, WM_LBUTTONDOWN, 1, (32 << 16) | 48));
        CHECK(PostMessageW(dialog, WM_CLOSE, 0, 0));
        CHECK(PostMessageW(frame, WM_CLOSE, 0, 0));
    }

    // Never block or spin indefinitely on missing input/quit in the regression path.
    for (unsigned n = 0;; ++n) {
        MSG msg;
        if (interactive) {
            BOOL result = GetMessageW(&msg, 0, 0, 0);
            CHECK(result != -1);
            if (!result) break;
        } else {
            CHECK(n < 128 && PeekMessageW(&msg, 0, 0, 0, PM_REMOVE));
            if (msg.message == WM_QUIT) break;
            if (msg.hwnd == frame && msg.message == WM_CLOSE) {
                CHECK(!IsWindow(dialog) && IsWindow(tile));
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (!interactive) {
        CHECK(alternate && clicked);
        CHECK(frame_paints > initial_frame && tile_paints > initial_tile + 1);
    }
    CHECK(!IsWindow(frame) && !IsWindow(tile) && !IsWindow(dialog));
    CHECK(UnregisterClassW(tile_class, instance));
    CHECK(UnregisterClassW(frame_class, instance));
    if (bitmap_cursors || animated) {
        SetCursor(arrow_cursor);
        CHECK(DestroyCursor(hand_cursor));
        if (!animated) CHECK(DestroyCursor(wait_cursor));
    }
    test_out("user_seamless ok\n");
    ExitProcess(0);
}
