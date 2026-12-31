#include "user_window.h"
__declspec(dllimport) BOOL SetKeyboardState(BYTE*);
__declspec(dllimport) BOOL GetKeyboardState(BYTE*);

typedef struct { DWORD size, mask; int min, max; DWORD page; int pos, track; } ScrollInfo;
typedef struct { DWORD size; int rect[4], button, top, bottom, reserved; DWORD state[6]; } BarInfo;
enum { ObjClient = -4, ObjVertical = -5, ObjHorizontal = -6, Invisible = 0x8000 };
__declspec(dllimport) BOOL GetScrollBarInfo(HANDLE, long, BarInfo*);
__declspec(dllimport) BOOL EnableScrollBar(HANDLE, unsigned, unsigned);
static BOOL (*native_bar_info)(HANDLE, long, BarInfo*);
typedef struct { HANDLE hwnd; DWORD msg; ULONG_PTR wp; LONG_PTR lp; DWORD time; long x, y; DWORD extra; } MSG;
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL PostMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL UpdateWindow(HANDLE);
__declspec(dllimport) HANDLE GetCapture(void);
__declspec(dllimport) HANDLE SetFocus(HANDLE);
__declspec(dllimport) HANDLE GetDC(HANDLE);
__declspec(dllimport) int ReleaseDC(HANDLE, HANDLE);
__declspec(dllimport) DWORD GetPixel(HANDLE, int, int);
__declspec(dllimport) HANDLE CreateRectRgn(int, int, int, int);
__declspec(dllimport) BOOL DeleteObject(HANDLE);
__declspec(dllimport) BOOL GetScrollInfo(HANDLE, int, ScrollInfo*);
__declspec(dllimport) int SetScrollInfo(HANDLE, int, const ScrollInfo*, BOOL);
__declspec(dllimport) int GetScrollPos(HANDLE, int);
__declspec(dllimport) BOOL ShowScrollBar(HANDLE, int, BOOL);
__declspec(dllimport) BOOL GetClientRect(HANDLE, int*);
__declspec(dllimport) BOOL GetMessageW(MSG*, HANDLE, DWORD, DWORD);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HANDLE, DWORD, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) const WORD* GetCommandLineW(void);
__declspec(dllimport) void PostQuitMessage(int);

__declspec(dllimport) HANDLE GetWindowDC(HANDLE);
__declspec(dllimport) BOOL ClientToScreen(HANDLE, int*);
__declspec(dllimport) BOOL SetProcessDpiAwarenessContext(HANDLE);
__declspec(dllimport) unsigned GetDpiForWindow(HANDLE);

static HANDLE vertical, horizontal;
__declspec(dllimport) DWORD GetSysColor(int);
__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
static DWORD track_color;
static int tracks, ends, commits, lines;
static BOOL interactive;
static BOOL themed;
static BOOL arrow_size;
static int held_lines, checks, nc_down;
static int style_changes;
static int scroll_command;
static BOOL veto_scroll;
static BOOL check_ranges;
static DWORD raised, down;
__declspec(dllimport) BOOL SetCursorPos(int, int);
__declspec(dllimport) ULONG_PTR SetTimer(HANDLE, ULONG_PTR, unsigned, void*);
__declspec(dllimport) BOOL KillTimer(HANDLE, ULONG_PTR);

static ScrollInfo info(HANDLE bar) {
    ScrollInfo si = {sizeof(si), 23};
    CHECK(GetScrollInfo(bar, 2, &si));
    return si;
}

static void drag_outside(HANDLE pane, int step);

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0xa1) ++nc_down;
    if (msg == 0x112 && ((wp & 0xfff0) == 0xf080 || (wp & 0xfff0) == 0xf070)) {
        scroll_command = (int)wp;
        CHECK(GetCapture() != hwnd);
        if (veto_scroll) return 0;
    }
    if (msg == 0x7d && (int)wp == -16) {
        ++style_changes;
        if (check_ranges) {
            ScrollInfo h = {sizeof(h), 7}, v = {sizeof(v), 7};
            CHECK(GetScrollInfo(hwnd, 0, &h) && GetScrollInfo(hwnd, 1, &v));
            CHECK(h.min == -5 && h.max == 99995 && h.page == 1);
            CHECK(v.min == 0 && v.max == 100020 && v.page == 20 && !v.pos);
        }
    }
    if (msg == 0x113 && wp == 0xfffe) test_fail("scroll hold timed out\n", __LINE__);
    if (msg == 0x8003) {
        drag_outside(hwnd, (int)wp);
        return 0;
    }
    if (msg == 0x8002) {
        HANDLE dc = GetWindowDC(hwnd);
        CHECK(GetPixel(dc, 191, 121) == track_color);
        CHECK(GetPixel(dc, 191, 21) != track_color);
        CHECK(GetPixel(dc, 191, 33) != track_color && GetPixel(dc, 191, 34) == track_color);
        ScrollInfo si = {sizeof(si), 3};
        CHECK(GetScrollInfo(hwnd, 1, &si) && si.min == 0 && si.max == 100020 && si.page == 20);
        CHECK(GetPixel(dc, 186, 60) == track_color);
        CHECK(GetPixel(dc, 191, 8) != GetPixel(dc, 184, 8));
        CHECK(GetPixel(dc, 191, 233) != GetPixel(dc, 184, 233));
        CHECK(ReleaseDC(hwnd, dc));
        ++checks;
        return 0;
    }
    if (msg == 0x8001) {
        CHECK(GetCapture() == hwnd);
        HANDLE dc = GetWindowDC(hwnd);
        DWORD pixel = GetPixel(dc, 191, 0);
        CHECK(ReleaseDC(hwnd, dc));
        if (!checks) {
            down = pixel;
            CHECK(down != raised && down != 0xffffffff);
        }
        CHECK(pixel == (wp ? down : raised));
        ++checks;
        return 0;
    }
    if (msg == 0x20a || msg == 0x20e) {
        static int remainder[2];
        int axis = msg == 0x20e;
        HANDLE bar = axis ? horizontal : vertical;
        remainder[axis] += (short)(wp >> 16);
        int steps = remainder[axis] / 120;
        remainder[axis] %= 120;
        if (steps) {
            ScrollInfo si = info(bar);
            si.pos += steps * (axis ? 3 : -3);
            si.mask = 4;
            SetScrollInfo(bar, 2, &si, 1);
            if (interactive) test_out("wheel\n");
        }
        return 0;
    }
    if (msg == 0x114 || msg == 0x115) {
        if (!lp) {
            ScrollInfo si = {sizeof(si), 22}; // SIF_PAGE | SIF_POS | SIF_TRACKPOS
            int axis = msg == 0x115;
            CHECK(GetScrollInfo(hwnd, axis, &si));
            switch ((WORD)wp) {
                case 0:
                    --si.pos;
                    if (held_lines && ++held_lines == 4) CHECK(PostMessageW(hwnd, 0x202, 0, (8 << 16) | 191));
                    break;
                case 1: ++si.pos; break;
                case 2: si.pos -= si.page; break;
                case 3: si.pos += si.page; break;
                case 4: ++commits; si.pos = si.track; break;
                case 5:
                    CHECK(GetCapture() == hwnd && (WORD)si.track == (WORD)(wp >> 16));
                    if (themed && !axis) {
                        ScrollInfo other = {sizeof(other), 23};
                        CHECK(GetScrollInfo(hwnd, 1, &other));
                        CHECK(other.min == 0 && other.max == 100020 && other.page == 20);
                        CHECK(!other.pos && !other.track);
                    }
                    if (themed) {
                        HANDLE dc = GetWindowDC(hwnd);
                        CHECK(dc && GetPixel(dc, 20, 20) != 0xffffffff);
                        CHECK(ReleaseDC(hwnd, dc));
                    }
                    ++tracks;
                    si.pos = si.track;
                    break;
                case 8: ++ends; return 0;
                default: return 0;
            }
            si.mask = 4;
            SetScrollInfo(hwnd, axis, &si, 1);
            return 0;
        }
        HANDLE bar = (HANDLE)lp;
        CHECK(bar == (msg == 0x114 ? horizontal : vertical));
        ScrollInfo si = info(bar);
        switch ((WORD)wp) {
            case 0: --si.pos; ++lines; break;
            case 1: ++si.pos; ++lines; break;
            case 2: si.pos -= si.page; break;
            case 3: si.pos += si.page; break;
            case 4:
                si.pos = (WORD)(wp >> 16);
                ++commits;
                if (interactive) test_out(bar == vertical ? "vertical drag\n" : "horizontal drag\n");
                break;
            case 5:
                CHECK(GetCapture() == bar);
                CHECK(si.track == (WORD)(wp >> 16));
                si.pos = si.track;
                ++tracks;
                break;
            case 8: ++ends; return 0;
            default: return 0;
        }
        si.mask = 4;
        SetScrollInfo(bar, 2, &si, 1);
        return 0;
    }
    if (msg == WM_DESTROY && interactive) PostQuitMessage(0);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HANDLE create_bar(HANDLE parent, int vert) {
    HANDLE bar = CreateWindowExW(0, L"ScrollBar", L"", 0x50010000 | vert, vert ? 350 : 20, 20,
                                  vert ? 24 : 300, vert ? 300 : 24, parent, (HANDLE)(ULONG_PTR)(1 + vert), instance, 0);
    CHECK(bar);
    ScrollInfo si = {sizeof(si), 7, -10, 89, 20, 100};
    CHECK(SetScrollInfo(bar, 2, &si, 1) == 70);
    ScrollInfo got = info(bar);
    CHECK(got.min == -10 && got.max == 89 && got.page == 20 && got.pos == 70);
    si.min = 0;
    si.max = 99;
    si.pos = 40;
    CHECK(SetScrollInfo(bar, 2, &si, 1) == 40);
    CHECK(UpdateWindow(bar));
    return bar;
}

static BOOL interactive_mode(void) {
    const WORD* p = GetCommandLineW();
    BOOL quoted = 0;
    while (*p && (quoted || (*p != ' ' && *p != '\t'))) {
        if (*p == '"') quoted = !quoted;
        ++p;
    }
    while (*p == ' ' || *p == '\t') ++p;
    themed = same_text(p, L"--aero") || same_text(p, L"\"--aero\"");
    arrow_size = same_text(p, L"--arrow-size") || same_text(p, L"\"--arrow-size\"");
    return same_text(p, L"--interactive") || same_text(p, L"\"--interactive\"");
}

static void drag(HANDLE bar, int destination) {
    int vert = bar == vertical;
    int start = vert ? (150 << 16) | 12 : (12 << 16) | 150;
    int finish = vert ? (destination << 16) | 12 : (12 << 16) | destination;
    tracks = commits = ends = 0;
    // USER32 checks VK_LBUTTON before entering its modal tracking loop.
    BYTE keys[256];
    CHECK(GetKeyboardState(keys));
    BYTE saved = keys[1];
    keys[1] = 128;
    CHECK(SetKeyboardState(keys));
    CHECK(PostMessageW(bar, 0x200, 1, finish));
    CHECK(PostMessageW(bar, 0x202, 0, finish));
    SendMessageW(bar, 0x201, 1, start);
    keys[1] = saved;
    CHECK(SetKeyboardState(keys));
    CHECK(tracks >= 2 && commits == 1 && ends == 1 && !GetCapture());
}


// A solid brush makes USER32 inset the track. Check both outer edges as
// well as the interior, without assuming which color starts the tile.
static void check_track(HANDLE dc, int x, int y, int vertical, int width) {
    DWORD face = GetSysColor(15), light = GetSysColor(20);
    DWORD first = GetPixel(dc, x, y);
    CHECK(first == face || first == light);
    DWORD second = first == face ? light : face;
    for (int i = 0; i < width; ++i) {
        int px = x + (vertical ? i : 0), py = y + (vertical ? 0 : i);
        CHECK(GetPixel(dc, px, py) == (i & 1 ? second : first));
        CHECK(GetPixel(dc, px + !vertical, py + vertical) == (i & 1 ? first : second));
    }
}

static void check_paint(HANDLE bar) {
    HANDLE dc = GetDC(bar);
    CHECK(dc);
    if (bar == vertical) check_track(dc, 0, 60, 1, 24);
    else check_track(dc, 60, 0, 0, 24);
    DWORD first = GetPixel(dc, 12, 12);
    CHECK(first != 0xffffffff);
    BOOL contrast = 0;
    for (int i = 2; i < 298 && !contrast; ++i) {
        DWORD pixel = bar == vertical ? GetPixel(dc, 12, i) : GetPixel(dc, i, 12);
        CHECK(pixel != 0xffffffff);
        contrast = pixel != first;
    }
    CHECK(ReleaseDC(bar, dc) && contrast);
}

static void mouse(HANDLE pane, DWORD msg, int x, int y) {
    CHECK(PostMessageW(pane, msg, msg == 0x200, (DWORD)y << 16 | (WORD)x));
}

// The native NC handler pumps the posted moves, checks and release itself.
static void press(HANDLE pane, int hit, int x, int y) {
    int pt[2] = {x, y};
    CHECK(ClientToScreen(pane, pt));
    BYTE keys[256];
    CHECK(GetKeyboardState(keys));
    BYTE saved = keys[1];
    keys[1] = 128;
    CHECK(SetKeyboardState(keys));
    int before = nc_down;
    scroll_command = 0;
    SendMessageW(pane, 0xa1, hit, (DWORD)pt[1] << 16 | (WORD)pt[0]);
    keys[1] = saved;
    CHECK(SetKeyboardState(keys));
    CHECK(nc_down == before + 1 && !GetCapture());
    // Win11 UxTheme sends the opposite SC_* base from the classic path.
    // COMCTL32 HandleScrollCmd selects the axis from the low hit code.
    CHECK(scroll_command == (themed ? (hit == 6 ? 0xf076 : 0xf087) : (hit == 6 ? 0xf086 : 0xf077)));
}

static HANDLE long_list(HANDLE frame) {
    // Borderless child: 200 pixels of travel for 100001 logical steps.
    HANDLE pane = CreateWindowExW(0, L"ScrollProbe", L"", 0x50000000, 40, 60, 200, 242,
                                  frame, 0, instance, 0);
    CHECK(pane);
    ScrollInfo si = {sizeof(si), 7, 0, 100020, 20, 50001};
    CHECK(SetScrollInfo(pane, 1, &si, 1) == si.pos);
    CHECK(UpdateWindow(pane));
    return pane;
}

static BarInfo query_bar(HANDLE pane, int id) {
    BarInfo result = {sizeof(result)}, native = {sizeof(native)};
    CHECK(GetScrollBarInfo(pane, id, &result));
    CHECK(native_bar_info(pane, id, &native));
    for (int i = 0; i < 4; ++i) CHECK(native.rect[i] == result.rect[i]);
    CHECK(native.button == result.button && native.top == result.top && native.bottom == result.bottom);
    for (int i = 0; i < 6; ++i) CHECK(native.state[i] == result.state[i]);
    return native;
}

static DWORD __stdcall query_other_thread(void* pane) {
    BarInfo v = {sizeof(v)};
    CHECK(native_bar_info(pane, ObjVertical, &v));
    CHECK(v.button == 17 && v.top == 117 && v.bottom == 125);
    return 0;
}

static void bar_queries(HANDLE frame) {
    HANDLE pane = long_list(frame);
    BarInfo b = {sizeof(b)};
    CHECK(GetScrollBarInfo(vertical, ObjClient, &b));
    CHECK(b.rect[3] - b.rect[1] == 300 && b.button == 17 && b.top == 124 && b.bottom == 177);
    CHECK(!native_bar_info(vertical, ObjClient, &b));
    CHECK(!native_bar_info(pane, 0, &b) && GetLastError() == 87 && b.top == 124);
    b.size--;
    CHECK(!native_bar_info(pane, ObjVertical, &b) && GetLastError() == 87 && b.top == 124);
    CHECK(!native_bar_info(pane, ObjVertical, 0) && GetLastError() == 998);
    b = query_bar(pane, ObjHorizontal);
    CHECK(b.state[0] == Invisible && !b.button && !b.rect[2]);
    HANDLE thread = CreateThread(0, 0, query_other_thread, pane, 0, 0);
    CHECK(thread && WaitForSingleObject(thread, 3000) == WAIT_OBJECT_0 && CloseHandle(thread));

    ScrollInfo si = {sizeof(si), 7, -10, 89, 20, 30};
    CHECK(SetScrollInfo(pane, 0, &si, 0) == 30);
    b = query_bar(pane, ObjHorizontal);
    CHECK(b.button == 17 && b.top == 77 && b.bottom == 107 && !b.state[2] && !b.state[4]);
    CHECK(EnableScrollBar(pane, 0, 1));
    b = query_bar(pane, ObjHorizontal);
    CHECK(!b.state[0] && b.state[1] == 1 && b.state[2] == 1 && !b.state[5]);
    CHECK(!query_bar(pane, ObjVertical).state[1]);
    CHECK(EnableScrollBar(pane, 0, 0));
    si.mask |= 8; // SIF_DISABLENOSCROLL keeps the axis visible but unavailable.
    si.page = 100;
    CHECK(SetScrollInfo(pane, 0, &si, 0) == -10);
    b = query_bar(pane, ObjHorizontal);
    CHECK(b.state[0] == 1 && b.state[1] == 1 && b.state[5] == 1 && !b.state[3] && b.top == 16);
    si.page = 0;
    si.pos = 89;
    CHECK(SetScrollInfo(pane, 0, &si, 0) == 89);
    b = query_bar(pane, ObjHorizontal);
    CHECK(!b.state[0] && b.top == 149 && b.bottom == 166 && b.state[4] == Invisible);
    CHECK(DestroyWindow(pane));
    CHECK(!native_bar_info(pane, ObjHorizontal, &b) && GetLastError() == 1400);

    // On a short bar the arrows share the available length, but the
    // page-based minimum thumb still uses half of the system metric.
    pane = CreateWindowExW(0, L"ScrollProbe", L"", WS_CHILD, 12, 30, 50, 25, frame, 0, instance, 0);
    CHECK(pane);
    si = (ScrollInfo){sizeof(si), 7, 0, 100, 1, 0};
    CHECK(SetScrollInfo(pane, 1, &si, 0) == 0);
    b = query_bar(pane, ObjVertical);
    CHECK(b.button == 12 && b.top == 12 && b.bottom == 20 && b.state[2] == Invisible);
    CHECK(DestroyWindow(pane));
}

__declspec(dllimport) DWORD SetPixel(HANDLE, int, int, DWORD);

static void motion(HANDLE pane, int hit, int x, int y) {
    int point[2] = {x, y};
    // A posted move alone leaves the pointer outside the pane. UxTheme's
    // TrackMouseEvent would queue an immediate leave in the modal loop.
    CHECK(ClientToScreen(pane, point) && SetCursorPos(point[0], point[1]));
    DWORD code = hit ? 0xa0 : 0x2a2;
    if (hit) CHECK(PostMessageW(pane, code, hit, (DWORD)point[1] << 16 | (WORD)point[0]));
    MSG msg;
    CHECK(PeekMessageW(&msg, pane, code, code, 1));
    DispatchMessageW(&msg);
}

static BOOL arrow_ink(DWORD pixel, DWORD track) {
    CHECK(pixel != 0xffffffff);
    for (int shift = 0; shift < 24; shift += 8) {
        int delta = (int)((pixel >> shift) & 255) - (int)((track >> shift) & 255);
        if (delta < -10 || delta > 10) return 1;
    }
    return 0;
}

static void check_arrow(HANDLE dc, int x, int y, int side, DWORD track, int vert, BOOL hover) {
    int left = side, top = side, right = 0, bottom = 0;
    // Exclude the one-pixel seam between the cell and the client.
    for (int j = 1; j < side - 1; ++j) {
        for (int i = 1; i < side - 1; ++i) {
            if (!arrow_ink(GetPixel(dc, x + i, y + j), track)) continue;
            if (i < left) left = i;
            if (j < top) top = j;
            if (i >= right) right = i + 1;
            if (j >= bottom) bottom = j + 1;
        }
    }
    if (!hover) {
        CHECK(left == side);
        return;
    }
    // Aero states 17/18 and 19/20 in the 13px and 20px strips. The up
    // stroke in the 20px frame is centered 1.5px below the frame center.
    int wide = side == 17 ? 8 : 11, narrow = side == 17 ? 6 : 9;
    CHECK(right - left == (vert ? wide : narrow));
    CHECK(bottom - top == (vert ? narrow : wide));
    CHECK(left + right >= side - 3 && left + right <= side + 3);
    CHECK(top + bottom >= side - 3 && top + bottom <= side + 3);
}

static void arrow_bars(HANDLE pane) {
    unsigned dpi = GetDpiForWindow(pane);
    CHECK(dpi == 96 || dpi == 192);
    test_out(dpi == 96 ? "arrow-size 96 DPI\n" : "arrow-size 192 DPI\n");
    int side = dpi == 96 ? 17 : 34;
    ScrollInfo si = {sizeof(si), 7, 0, 99, 20, 40};
    for (int axis = 0; axis < 2; ++axis) CHECK(SetScrollInfo(pane, axis, &si, 1) == 40);
    int client[4];
    CHECK(GetClientRect(pane, client));
    int w = client[2], h = client[3];
    CHECK(w + side == 200 && h + side == 242);
    int origin[2] = {0};
    CHECK(ClientToScreen(pane, origin));
    BarInfo v = query_bar(pane, ObjVertical), b = query_bar(pane, ObjHorizontal);
    CHECK(v.button == side && b.button == side);
    CHECK(v.rect[0] == origin[0] + w && v.rect[1] == origin[1]);
    CHECK(v.rect[2] == origin[0] + 200 && v.rect[3] == origin[1] + h);
    CHECK(b.rect[0] == origin[0] && b.rect[1] == origin[1] + h);
    CHECK(b.rect[2] == origin[0] + w && b.rect[3] == origin[1] + 242);
    HANDLE dc = GetWindowDC(pane);
    CHECK(dc);
    for (int vert = 0; vert < 2; ++vert) {
        int x = vert ? w + side / 2 : w / 2;
        int y = vert ? h / 2 : h + side / 2;
        // Hover the thumb, not the arrows, then return to the client.
        motion(pane, vert ? 7 : 6, x, y);
        for (int hover = 1; hover >= 0; --hover) {
            if (!hover) motion(pane, 0, 20, 20);
            DWORD track = GetPixel(dc, vert ? x : side + 4, vert ? side + 4 : y);
            CHECK(track != 0xffffffff);
            check_arrow(dc, vert ? w : 0, vert ? 0 : h, side, track, vert, hover);
            check_arrow(dc, vert ? w : w - side, vert ? h - side : h, side, track, vert, hover);
        }
    }
    CHECK(ReleaseDC(pane, dc));
}

static void check_thumb(HANDLE dc, int vert, int start, int end) {
    for (int p = start - 1; p <= end; ++p) {
        DWORD pixel = vert ? GetPixel(dc, 191, p) : GetPixel(dc, p, 233);
        CHECK(pixel != 0xffffffff && (pixel != track_color) == (p >= start && p < end));
    }
}

// Run inside COMCTL32's modal loop. Move the real pointer as well as posting
// the captured client move so TrackMouseEvent sees each boundary crossing.
static void drag_outside(HANDLE pane, int step) {
    static const int x[] = {182, -300, 191, -300}; // just outside, snap back, return, release outside
    CHECK(GetCapture() == pane);
    if (step) {
        HANDLE dc = GetWindowDC(pane);
        CHECK(dc && GetPixel(dc, 191, 8) != GetPixel(dc, 184, 8));
        CHECK(GetPixel(dc, 191, 233) != GetPixel(dc, 184, 233));
        CHECK(ReleaseDC(pane, dc));
        CHECK((GetScrollPos(pane, 1) > 0) == (step & 1));
    }
    if (step == 4) {
        mouse(pane, 0x202, x[3], 121);
        return;
    }
    int pt[] = {x[step], 121};
    CHECK(ClientToScreen(pane, pt) && SetCursorPos(pt[0], pt[1]));
    mouse(pane, 0x200, x[step], 121);
    CHECK(PostMessageW(pane, 0x8003, step + 1, 0));
}

static void themed_bars(HANDLE pane) {
    HANDLE dc = GetWindowDC(pane);
    CHECK(dc);
    track_color = GetPixel(dc, 191, 60);
    CHECK(track_color != 0xffffffff && GetPixel(dc, 191, 121) != track_color);
    int vertical_styles = style_changes;
    CHECK(GetPixel(dc, 191, 8) == GetPixel(dc, 184, 8));
    // 208px track, 17px minimum. Grab near the end, outside the classic
    // 8px thumb. The original offset must be retained all the way to zero.
    check_thumb(dc, 1, 113, 130);
    BarInfo v = query_bar(pane, ObjVertical);
    CHECK(v.top == 117 && v.bottom == 125); // Accessibility uses the classic minimum.
    veto_scroll = 1;
    press(pane, 7, 191, 128);
    veto_scroll = 0;
    CHECK(!tracks && !commits && !ends && GetScrollPos(pane, 1) == 50001);
    motion(pane, 7, 191, 128);
    check_thumb(dc, 1, 113, 130);
    CHECK(GetPixel(dc, 191, 8) != GetPixel(dc, 184, 8));
    int prior_tracks = tracks;
    mouse(pane, 0x200, 191, 96);
    mouse(pane, 0x200, 191, 64);
    mouse(pane, 0x200, 191, 32);
    CHECK(PostMessageW(pane, 0x8002, 0, 0));
    mouse(pane, 0x202, 191, 0);
    press(pane, 7, 191, 128);
    CHECK(checks == 1 && GetScrollPos(pane, 1) == 0);
    CHECK(tracks >= prior_tracks + 3); // Intermediate SB_THUMBTRACKs are not coalesced away.
    CHECK(style_changes == vertical_styles);
    motion(pane, 0, 20, 20);
    motion(pane, 7, 191, 25);
    CHECK(PostMessageW(pane, 0x8003, 0, 0));
    press(pane, 7, 191, 25);
    MSG leave;
    CHECK(PeekMessageW(&leave, pane, 0x2a2, 0x2a2, 1));
    DispatchMessageW(&leave);
    CHECK(!PeekMessageW(&leave, pane, 0x2a2, 0x2a2, 1));
    CHECK(GetPixel(dc, 191, 8) == GetPixel(dc, 184, 8));
    CHECK(GetPixel(dc, 191, 233) == GetPixel(dc, 184, 233));
    ScrollInfo si = {sizeof(si), 7, 0, 99, 20, 40};
    CHECK(SetScrollInfo(pane, 0, &si, 1) == 40);
    CHECK(GetPixel(dc, 91, 233) != GetPixel(dc, 45, 233));
    CHECK(GetPixel(dc, 91, 229) == GetPixel(dc, 45, 229));
    CHECK(GetPixel(dc, 91, 237) == GetPixel(dc, 45, 237));
    // Repainting either axis must not send WM_STYLECHANGED back into the
    // control while the other axis has an uninitialized page or position.
    int before = style_changes;
    check_thumb(dc, 0, 77, 107);
    for (int i = 0; i < 3; ++i) {
        motion(pane, 6, 91, 233);
        check_thumb(dc, 0, 77, 107);
        motion(pane, 0, 20, 20);
        SendMessageW(pane, 0x85, 1, 0);
        check_thumb(dc, 0, 77, 107);
    }
    CHECK(style_changes == before);

    // Horizontal minimum at a negative lower bound. A 66px move covers
    // exactly half the themed travel (149 - 17), not the classic travel.
    ScrollInfo wide = {sizeof(wide), 7, -5, 99995, 1, -5};
    check_ranges = 1;
    before = style_changes;
    CHECK(SetScrollInfo(pane, 0, &wide, 1) == -5);
    CHECK(style_changes > before); // Range changes still exercise reentrant style notifications.
    before = style_changes;
    motion(pane, 6, 32, 233);
    CHECK(GetPixel(dc, 32, 233) != track_color && GetPixel(dc, 34, 233) == track_color);
    mouse(pane, 0x200, 98, 233);
    mouse(pane, 0x202, 98, 233);
    press(pane, 6, 32, 233);
    CHECK(GetScrollPos(pane, 0) == 49995);
    check_thumb(dc, 0, 83, 100);
    mouse(pane, 0x200, 150, 233);
    mouse(pane, 0x202, 150, 233);
    press(pane, 6, 84, 233);
    CHECK(GetScrollPos(pane, 0) == 99995 && GetScrollPos(pane, 1) == 0);
    check_ranges = 0;
    CHECK(style_changes == before); // Acknowledging a thumb drag must not relayout the control.
    CHECK(ReleaseDC(pane, dc));
}

static void clipped_bars(HANDLE pane, HANDLE dc, DWORD face) {
    // Borderless pane: client and window origins coincide. Select one pixel
    // at a time on the vertical thumb, horizontal thumb and shared corner.
    int origin[2] = {0, 0};
    CHECK(ClientToScreen(pane, origin));
    const int points[][2] = {{191, 21}, {91, 233}, {191, 233}};
    DWORD mark = 0x135724;
    for (int i = 0; i < 3; ++i) {
        int x = points[i][0], y = points[i][1];
        CHECK(SetPixel(dc, x, y, mark) == mark && SetPixel(dc, x + 1, y, mark) == mark);
    }
    for (int i = 0; i < 3; ++i) {
        int x = origin[0] + points[i][0], y = origin[1] + points[i][1];
        HANDLE region = CreateRectRgn(x, y, x + 1, y + 1);
        CHECK(region && !SendMessageW(pane, 0x85, (ULONG_PTR)region, 0));
        CHECK(DeleteObject(region));
        for (int j = 0; j < 3; ++j) {
            int px = points[j][0], py = points[j][1];
            CHECK(GetPixel(dc, px, py) == (j == i ? face : mark));
            CHECK(GetPixel(dc, px + 1, py) == mark);
        }
        CHECK(SetPixel(dc, points[i][0], points[i][1], mark) == mark);
    }
    CHECK(!SendMessageW(pane, 0x85, 1, 0));
}

static void embedded(HANDLE pane) {
    tracks = commits = ends = 0;
    HANDLE window = GetWindowDC(pane);
    CHECK(window && SetPixel(window, 182, 121, 0x135724) == 0x135724);
    DWORD middle = GetPixel(window, 191, 121);
    CHECK(middle == GetSysColor(15));
    check_track(window, 183, 60, 1, 17);
    mouse(pane, 0x200, 191, 22);
    mouse(pane, 0x200, 191, 21);
    mouse(pane, 0x202, 191, 0);
    press(pane, 7, 191, 121);
    CHECK(tracks >= 3);
    CHECK(GetScrollPos(pane, 1) == 0 && !GetCapture());
    BarInfo v = query_bar(pane, ObjVertical);
    CHECK(v.top == 17 && v.bottom == 25 && v.state[2] == Invisible && !v.state[4]);
    check_track(window, 183, 121, 1, 17);
    CHECK(GetPixel(window, 191, 21) == middle);
    CHECK(GetPixel(window, 182, 121) == 0x135724 && ReleaseDC(pane, window));
    ScrollInfo horizontal_info = {sizeof(horizontal_info), 7, 0, 99, 20, 40};
    CHECK(SetScrollInfo(pane, 0, &horizontal_info, 1) == 40);
    CHECK(SendMessageW(pane, 0x85, 1, 0) == 0); // WM_NCPAINT redraws both axes.
    window = GetWindowDC(pane);
    CHECK(window && GetPixel(window, 91, 233) == middle && GetPixel(window, 191, 21) == middle);
    check_track(window, 40, 225, 0, 17);
    check_track(window, 183, 60, 1, 17);
    CHECK(GetPixel(window, 191, 233) == middle);
    clipped_bars(pane, window, middle);
    CHECK(ReleaseDC(pane, window));
    mouse(pane, 0x200, 0, 233);
    mouse(pane, 0x202, 0, 233);
    press(pane, 6, 91, 233);
    CHECK(GetScrollPos(pane, 0) == 0 && GetScrollPos(pane, 1) == 0);
    CHECK(ShowScrollBar(pane, 0, 0));
    mouse(pane, 0x200, 191, 240);
    mouse(pane, 0x202, 191, 240);
    press(pane, 7, 191, 21);
    CHECK(GetScrollPos(pane, 1) == 100001 && commits == 3 && ends == 3);
    v = query_bar(pane, ObjVertical);
    CHECK(v.top == 217 && v.bottom == 225 && !v.state[2] && v.state[4] == Invisible);

    HANDLE dc = GetWindowDC(pane);
    CHECK(dc);
    raised = GetPixel(dc, 191, 0);
    CHECK(raised != 0xffffffff);
    CHECK(PostMessageW(pane, 0x8001, 1, 0));
    mouse(pane, 0x200, 170, 8);
    CHECK(PostMessageW(pane, 0x8001, 0, 0));
    mouse(pane, 0x200, 191, 8);
    CHECK(PostMessageW(pane, 0x8001, 1, 0));
    mouse(pane, 0x202, 191, 8);
    press(pane, 7, 191, 8);
    CHECK(checks == 3 && GetScrollPos(pane, 1) < 100001);
    CHECK(GetPixel(dc, 191, 0) == raised && !GetCapture());
    CHECK(ReleaseDC(pane, dc));

    int pos = GetScrollPos(pane, 1);
    mouse(pane, 0x202, 191, 60);
    press(pane, 7, 191, 60);
    CHECK(GetScrollPos(pane, 1) == pos - 20);
    int before = ends;
    CHECK(PostMessageW(pane, 0x1f, 0, 0)); // WM_CANCELMODE
    press(pane, 7, 191, 8);
    CHECK(ends == before + 1);

    // Same-ID application watchdog must survive the system repeat timer.
    int pt[2] = {191, 8};
    CHECK(ClientToScreen(pane, pt) && SetCursorPos(pt[0], pt[1]));
    CHECK(SetTimer(pane, 0xfffe, 2500, 0) == 0xfffe);
    held_lines = 1;
    pos = GetScrollPos(pane, 1);
    press(pane, 7, 191, 8);
    CHECK(held_lines == 4 && GetScrollPos(pane, 1) == pos - 3);
    CHECK(KillTimer(pane, 0xfffe));
    held_lines = 0;
}

static void window_bars(HANDLE frame) {
    int before[4], now[4];
    CHECK(GetClientRect(frame, before));
    ScrollInfo si = {sizeof(si), 7, 0, 99, 20, 98};
    CHECK(SetScrollInfo(frame, 1, &si, 1) == 80);
    ScrollInfo saved = {sizeof(saved), 7};
    CHECK(GetScrollInfo(frame, 1, &saved) && saved.min == 0 && saved.max == 99);
    CHECK(saved.page == 20 && saved.pos == 80 && GetScrollPos(frame, 1) == 80);
    CHECK(GetClientRect(frame, now) && now[2] == before[2] - 17 && now[3] == before[3]);
    CHECK(ShowScrollBar(frame, 0, 1));
    CHECK(GetClientRect(frame, now) && now[2] == before[2] - 17 && now[3] == before[3] - 17);
    si.page = 100;
    CHECK(SetScrollInfo(frame, 1, &si, 1) == 0);
    CHECK(GetScrollPos(frame, 1) == 0);
    CHECK(GetClientRect(frame, now) && now[2] == before[2] && now[3] == before[3] - 17);
    CHECK(ShowScrollBar(frame, 3, 0));
    CHECK(GetClientRect(frame, now) && now[2] == before[2] && now[3] == before[3]);
}

static void regression(void) {
    check_paint(vertical);
    check_paint(horizontal);
    drag(vertical, 220);
    int pos = info(vertical).pos;
    CHECK(pos > 40 && info(horizontal).pos == 40);
    drag(horizontal, 80);
    int left = info(horizontal).pos;
    CHECK(left < 40 && info(vertical).pos == pos);
    SendMessageW(horizontal, 0x100, 0x27, 1); // VK_RIGHT
    SendMessageW(horizontal, 0x101, 0x27, 1);
    CHECK(lines == 1 && info(horizontal).pos == left + 1);
    SendMessageW(vertical, 0x20a, 60 << 16, 0);
    CHECK(info(vertical).pos == pos);
    SendMessageW(vertical, 0x20a, 60 << 16, 0);
    CHECK(info(vertical).pos == pos - 3);
    SendMessageW(horizontal, 0x20e, 120 << 16, 0);
    CHECK(info(horizontal).pos == left + 4);
}

void mainCRTStartup(void) {
    interactive = interactive_mode();
    if (arrow_size) CHECK(SetProcessDpiAwarenessContext((HANDLE)-4)); // PMv2
    if (themed || arrow_size) CHECK(LoadLibraryW(L"uxtheme.dll"));
#ifdef COMMON_V6
    CHECK(LoadLibraryW(L"comctl32.dll"));
#endif
    register_class(L"ScrollProbe", proc);
    native_bar_info = GetProcAddress(GetModuleHandleA("win32u.dll"), "NtUserGetScrollBarInfo");
    CHECK(native_bar_info);
    HANDLE frame = CreateWindowExW(0, L"ScrollProbe", L"Scroll - drag or wheel, Esc closes", 0x12cf0000,
                                    80, 80, 430, 400, 0, 0, instance, 0);
    CHECK(frame && UpdateWindow(frame));
    vertical = create_bar(frame, 1);
    horizontal = create_bar(frame, 0);
    SetFocus(vertical);
    if (interactive) {
        MSG msg;
        BOOL result;
        long_list(frame);
        while ((result = GetMessageW(&msg, 0, 0, 0)) > 0) {
            if (msg.msg == 0x100 && msg.wp == 27) {
                CHECK(DestroyWindow(frame));
                continue;
            }
            DispatchMessageW(&msg);
        }
        CHECK(!result);
    } else if (arrow_size) {
        arrow_bars(long_list(frame));
        CHECK(DestroyWindow(frame));
    } else if (themed) {
        themed_bars(long_list(frame));
        CHECK(DestroyWindow(frame));
    } else {
        bar_queries(frame);
        embedded(long_list(frame));
        window_bars(frame);
        regression();
        CHECK(DestroyWindow(frame));
    }
    CHECK(!IsWindow(frame) && !IsWindow(vertical) && !IsWindow(horizontal));
    CHECK(UnregisterClassW(L"ScrollProbe", instance));
    test_out("user_scroll ok\n");
    ExitProcess(0);
}
