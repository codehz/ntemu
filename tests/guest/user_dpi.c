#include "user_window.h"

#define API __declspec(dllimport)
#define UNAWARE ((HANDLE)-1)
#define SYSTEM ((HANDLE)-2)
#define PMV2 ((HANDLE)-4)
#ifdef DPI_PMV2
#define INITIAL PMV2
#define OTHER UNAWARE
#define TITLE L"Ntemu DPI PMv2"
#else
#define INITIAL UNAWARE
#define OTHER PMV2
#define TITLE L"Ntemu DPI unaware"
#endif

#define WM_PAINT 0x0f
#define WM_CLOSE 0x10
#define WM_KEYDOWN 0x100
#define WM_LBUTTONDOWN 0x201

typedef struct { int left, top, right, bottom; } Rect;
typedef struct {
    HANDLE dc;
    BOOL erase;
    Rect rect;
    BOOL restore, update;
    unsigned char reserved[32];
} Paint;
typedef struct {
    HANDLE hwnd;
    DWORD message;
    ULONG_PTR wp;
    LONG_PTR lp;
    DWORD time;
    int x, y;
    DWORD private_data;
} Msg;

API const WORD* GetCommandLineW(void);
API HANDLE GetThreadDpiAwarenessContext(void);
API HANDLE SetThreadDpiAwarenessContext(HANDLE);
API HANDLE GetWindowDpiAwarenessContext(HANDLE);
API BOOL AreDpiAwarenessContextsEqual(HANDLE, HANDLE);
API int GetAwarenessFromDpiAwarenessContext(HANDLE);
API unsigned GetDpiForWindow(HANDLE);
API unsigned GetDpiForSystem(void);
API BOOL SetProcessDpiAwarenessContext(HANDLE);
API HANDLE GetDC(HANDLE);
API int GetDeviceCaps(HANDLE, int);
API int ReleaseDC(HANDLE, HANDLE);
API int GetSystemMetrics(int);
API BOOL GetWindowRect(HANDLE, Rect*);
API BOOL GetClientRect(HANDLE, Rect*);
typedef struct { unsigned length, flags, show; int points[4]; Rect normal; } Placement;
API BOOL GetWindowPlacement(HANDLE, Placement*);
API BOOL SetWindowPlacement(HANDLE, const Placement*);
API LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API BOOL ShowWindow(HANDLE, int);
API BOOL InvalidateRect(HANDLE, const Rect*, BOOL);
API BOOL UpdateWindow(HANDLE);
API HANDLE BeginPaint(HANDLE, Paint*);
API BOOL EndPaint(HANDLE, const Paint*);
API HANDLE CreateSolidBrush(DWORD);
API int FillRect(HANDLE, const Rect*, HANDLE);
API BOOL DeleteObject(HANDLE);
API DWORD GetPixel(HANDLE, int, int);
API BOOL GetMessageW(Msg*, HANDLE, DWORD, DWORD);
API LONG_PTR DispatchMessageW(const Msg*);
API BOOL SetWindowPos(HANDLE, HANDLE, int, int, int, int, unsigned);
API LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);

static unsigned dpi = 96, paints;
static BOOL interactive, odd, flipped, done;
static HANDLE child, grandchild;
static unsigned restore_dpi;
static unsigned phase;

// [expected-system-dpi] [--interactive|--odd]; accept quoted arguments too.
static void options(void) {
    const WORD* p = GetCommandLineW();
    BOOL have_dpi = 0;
    for (unsigned arg = 0; *p; ++arg) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        BOOL quoted = *p == '"';
        if (quoted) ++p;
        const WORD* start = p;
        while (*p && (quoted ? *p != '"' : (*p != ' ' && *p != '\t'))) ++p;
        const WORD* end = p;
        if (quoted) {
            CHECK(*p == '"');
            ++p;
        }
        if (!arg) continue;
        if (*start == '-') {
            odd = end - start == 5;
            const WORD* flag = odd ? L"--odd" : L"--interactive";
            while (start != end && *flag && *flag == *start) ++start, ++flag;
            CHECK(start == end && !*flag && !interactive);
            interactive = 1;
        } else {
            CHECK(!have_dpi);
            have_dpi = 1;
            dpi = 0;
            while (start != end) {
                CHECK(*start >= '0' && *start <= '9' && dpi < 1000);
                dpi = dpi * 10 + *start++ - '0';
            }
            CHECK(dpi > 0);
        }
    }
}

static void thread_context(HANDLE expected) {
    HANDLE ctx = GetThreadDpiAwarenessContext();
    CHECK(AreDpiAwarenessContextsEqual(ctx, expected));
    CHECK(GetAwarenessFromDpiAwarenessContext(ctx) ==
          (expected == UNAWARE ? 0 : expected == SYSTEM ? 1 : 2));
    CHECK(GetDpiForSystem() == (expected == UNAWARE ? 96 : dpi));
}

static void window_context(HANDLE hwnd, HANDLE expected) {
    CHECK(AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(hwnd), expected));
    CHECK(GetDpiForWindow(hwnd) == (expected == UNAWARE ? 96 : dpi));
}

// All edges are multiples of 96, so fractional scales require no rounding.
static void geometry(HANDLE hwnd, int unit) {
    Rect r;
    CHECK(GetWindowRect(hwnd, &r));
    CHECK(r.left == unit && r.top == unit);
    CHECK(r.right == 4 * unit && r.bottom == 3 * unit);
}

static HANDLE popup(HANDLE ctx) {
    HANDLE hwnd = CreateWindowExW(0, L"NtemuDpi", TITLE, WS_POPUP,
                                  96, 96, 288, 192, 0, 0, instance, 0);
    CHECK(hwnd);
    window_context(hwnd, ctx);
    geometry(hwnd, 96);
    Rect r;
    CHECK(GetClientRect(hwnd, &r));
    CHECK(!r.left && !r.top && r.right == 288 && r.bottom == 192);
    HANDLE edge = CreateWindowExW(0x200, L"NtemuDpi", L"", WS_CHILD, 5, 6, 100, 50, hwnd, 0, instance, 0);
    CHECK(edge && GetSystemMetrics(45) == 2 && GetSystemMetrics(46) == 2);
    CHECK(GetClientRect(edge, &r) && r.right == 96 && r.bottom == 46);
    CHECK(DestroyWindow(edge));
    return hwnd;
}

static void fill(HANDLE dc, int left, int right, DWORD color) {
    Rect r = {left, 0, right, 192};
    HANDLE brush = CreateSolidBrush(color);
    CHECK(brush && FillRect(dc, &r, brush));
    CHECK(DeleteObject(brush));
}

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    switch (msg) {
    case 0x8001:
        thread_context(INITIAL);
        CHECK(SendMessageW((HANDLE)wp, 0x8002, 0, 0) == 42);
        thread_context(INITIAL);
        return 43;
    case 0x8002:
        thread_context(OTHER);
        return 42;
    case 0x2e2: // WM_DPICHANGED_BEFOREPARENT
        CHECK(!wp && !lp && hwnd == (phase ? child : grandchild) && phase < 2);
        ++phase;
        return 0;
    case 0x2e0: {
        CHECK(INITIAL == PMV2 && phase == 2 && lp);
        unsigned next = GetDpiForWindow(hwnd);
        CHECK(wp == (next | (next << 16)) && next != dpi);
        CHECK(GetDpiForWindow(child) == next && GetDpiForWindow(grandchild) == next);
        // This descendant stays maximized across every output change. Its
        // normal size must scale from the original DPI without rounding drift.
        Placement saved = {sizeof(Placement)};
        CHECK(GetWindowPlacement(grandchild, &saved) && saved.show == 3);
        CHECK(saved.normal.right == (int)((97 * next + restore_dpi / 2) / restore_dpi));
        CHECK(saved.normal.bottom == (int)((59 * next + restore_dpi / 2) / restore_dpi));
        Rect* r = (Rect*)lp;
        int width = r->right - r->left, height = r->bottom - r->top;
        CHECK(width == (int)(3 * next) && height == (int)(2 * next));
        CHECK(SetWindowPos(hwnd, 0, r->left, r->top, width, height, 0x14));
        dpi = next;
        ++phase;
        return 0;
    }
    case 0x2e3: // WM_DPICHANGED_AFTERPARENT
        CHECK(!wp && !lp && phase >= 3 && hwnd == (phase == 3 ? child : grandchild));
        if (++phase == 5) {
            phase = 0;
            test_out(dpi == 192 ? "DPI 192\n" : dpi == 168 ? "DPI 168\n" : dpi == 144 ? "DPI 144\n" :
                     dpi == 120 ? "DPI 120\n" : dpi == 96 ? "DPI 96\n" : "DPI changed\n");
        }
        return 0;
    case WM_PAINT: {
        Paint paint;
        HANDLE dc = BeginPaint(hwnd, &paint);
        CHECK(dc);
        DWORD left = flipped ? 0xff0000 : 0x0000ff;
        DWORD right = flipped ? 0x0000ff : 0xff0000;
        fill(dc, 0, 144, left);
        fill(dc, 144, 288, right);
        // A native projection preserves the one-device-pixel stripe.
        fill(dc, 72, 73, 0x00ff00);
        if (odd) {
            Rect stripe = {0, 96, 288, 97};
            // A one-pixel client-drawn outline must not grow when the
            // compositor rounds both dimensions up to whole logical units.
            Rect bottom = {0, 190, 287, 191}, edge = {286, 0, 287, 191};
            HANDLE brush = CreateSolidBrush(0x00ff00);
            CHECK(brush && FillRect(dc, &stripe, brush));
            CHECK(FillRect(dc, &bottom, brush) && FillRect(dc, &edge, brush));
            CHECK(DeleteObject(brush));
        }
        if (!odd && paint.rect.left == 0 && paint.rect.top == 0 &&
            paint.rect.right == 288 && paint.rect.bottom == 192) {
            CHECK(GetPixel(dc, 0, 0) == left && GetPixel(dc, 143, 96) == left);
            CHECK(GetPixel(dc, 72, 96) == 0x00ff00 && GetPixel(dc, 73, 96) == left);
            CHECK(GetPixel(dc, 144, 96) == right && GetPixel(dc, 287, 191) == right);
            ++paints;
        }
        CHECK(EndPaint(hwnd, &paint));
        return 0;
    }
    case 0x200: // WM_MOUSEMOVE
        if (odd && !flipped && (unsigned short)lp == 200 && (unsigned short)(lp >> 16) == 100) {
            Rect patch = {140, 90, 287, 191};
            flipped = 1;
            CHECK(InvalidateRect(hwnd, &patch, 0));
        }
        break;
    case WM_CLOSE:
        done = 1;
        return 0;
    case WM_KEYDOWN:
        if (wp == 27) done = 1;
        if (wp != ' ') return 0;
        // fall through
    case WM_LBUTTONDOWN:
        if (msg == WM_LBUTTONDOWN && interactive && (unsigned short)lp == dpi &&
            (unsigned short)(lp >> 16) == dpi / 2) test_out("DPI hit\n");
        flipped = !flipped;
        CHECK(InvalidateRect(hwnd, 0, 0));
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void check_contexts(HANDLE first) {
    CHECK(!SetProcessDpiAwarenessContext(OTHER));
    HANDLE original = SetThreadDpiAwarenessContext(OTHER);
    CHECK(AreDpiAwarenessContextsEqual(original, INITIAL));
    thread_context(OTHER);
    window_context(first, INITIAL);
    HANDLE second = popup(OTHER);
    HANDLE previous = SetThreadDpiAwarenessContext(SYSTEM);
    CHECK(AreDpiAwarenessContextsEqual(previous, OTHER));
    thread_context(SYSTEM);
    CHECK(SendMessageW(first, 0x8001, (ULONG_PTR)second, 0) == 43);
    thread_context(SYSTEM);
    geometry(INITIAL == UNAWARE ? first : second, dpi);
    geometry(INITIAL == PMV2 ? first : second, 96);
    CHECK(AreDpiAwarenessContextsEqual(SetThreadDpiAwarenessContext(previous), SYSTEM));
    thread_context(OTHER);
    // Identical saved coordinates mean logical units for an unaware caller,
    // but device pixels for the PMv2 caller.
    if (INITIAL == PMV2) {
        Placement p = {sizeof(Placement), 1, 0, {24, 48, -1, -1}, {96, 96, 384, 288}};
        CHECK(SetWindowPlacement(first, &p));
        geometry(first, 96);
        CHECK(AreDpiAwarenessContextsEqual(SetThreadDpiAwarenessContext(PMV2), UNAWARE));
        geometry(first, dpi);
        CHECK(GetWindowPlacement(first, &p) && p.normal.right == (int)(4 * dpi));
        CHECK(p.points[1] == (int)((dpi + 1) / 2) && p.points[2] == -1 && p.points[3] == -1);
        p.normal = (Rect){96, 96, 384, 288};
        CHECK(SetWindowPlacement(first, &p));
        geometry(first, 96);
        CHECK(AreDpiAwarenessContextsEqual(SetThreadDpiAwarenessContext(UNAWARE), PMV2));
    }
    // Notepad temporarily switches to unaware coordinates for both save and restore.
    if (OTHER == UNAWARE && dpi == 192) {
        for (int i = 0; i < 3; ++i) {
            Placement saved = {sizeof(Placement)};
            CHECK(GetWindowPlacement(first, &saved));
            saved.show = 0;
            CHECK(SetWindowPlacement(first, &saved));
            geometry(first, 48);
        }
    }
    CHECK(DestroyWindow(second));
    CHECK(!GetDpiForWindow(second));
    CHECK(AreDpiAwarenessContextsEqual(SetThreadDpiAwarenessContext(original), OTHER));
    thread_context(INITIAL);
    window_context(first, INITIAL);
    geometry(first, 96);
}

void mainCRTStartup(void) {
    options();
    thread_context(INITIAL);
    HANDLE screen = GetDC(0);
    CHECK(screen && GetDeviceCaps(screen, 88) == (int)GetDpiForSystem());
    CHECK(GetDeviceCaps(screen, 8) == GetSystemMetrics(0));
    CHECK(ReleaseDC(0, screen));
    register_class(L"NtemuDpi", proc);
    HANDLE first = popup(INITIAL);

    if (odd) {
        CHECK(SetWindowPos(first, 0, 0, 0, 287, 191, 0x16));
    } else check_contexts(first);
    if (interactive && !odd && INITIAL == PMV2) {
        child = create_window(L"NtemuDpi", L"child", first);
        restore_dpi = dpi;
        grandchild = CreateWindowExW(0, L"NtemuDpi", L"grandchild", WS_CHILD | 0x01000000,
                                     0, 0, 97, 59, child, 0, instance, 0);
        CHECK(grandchild);
    }
    ShowWindow(first, 5);
    paints = 0;
    CHECK(InvalidateRect(first, 0, 0));
    CHECK(UpdateWindow(first) && (odd || paints));
    if (interactive) test_out("DPI ready: Space/click swaps colors, Esc closes\n");
    while (interactive && !done) {
        Msg msg;
        int status = GetMessageW(&msg, 0, 0, 0);
        CHECK(status >= 0);
        if (!status) break;
        DispatchMessageW(&msg);
    }
    CHECK(!phase);
    CHECK(DestroyWindow(first));
    CHECK(UnregisterClassW(L"NtemuDpi", instance));
#ifdef DPI_PMV2
    test_out("user_dpi_pmv2 ok\n");
#else
    test_out("user_dpi ok\n");
#endif
    ExitProcess(0);
}
