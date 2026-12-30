#include "user_window.h"

typedef struct {
    int height, width, escapement, orientation, weight;
    BYTE italic, underline, strike, charset, precision, clip, quality, pitch;
    WORD face[32];
} Font;
typedef struct {
    DWORD size;
    HANDLE owner, dc;
    Font *font;
    int points;
    DWORD flags, color;
    LONG_PTR data;
    WNDPROC hook;
    const WORD *template_name;
    HANDLE module;
    WORD *style;
    WORD type;
    int minimum, maximum;
} Choice;
_Static_assert(sizeof(Choice) == 104 && sizeof(Font) == 92, "CHOOSEFONTW");
typedef void (__stdcall *Timer)(HANDLE, unsigned, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL ChooseFontW(Choice*);
__declspec(dllimport) DWORD CommDlgExtendedError(void);
__declspec(dllimport) BOOL SetProcessDPIAware(void);
__declspec(dllimport) ULONG_PTR SetTimer(HANDLE, ULONG_PTR, unsigned, Timer);
__declspec(dllimport) BOOL KillTimer(HANDLE, ULONG_PTR);
__declspec(dllimport) DWORD GetCurrentThreadId(void);
__declspec(dllimport) BOOL EnumThreadWindows(DWORD, BOOL (__stdcall *)(HANDLE, LONG_PTR), LONG_PTR);
__declspec(dllimport) BOOL IsWindowVisible(HANDLE);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) HANDLE GetDlgItem(HANDLE, int);
__declspec(dllimport) BOOL IsWindowEnabled(HANDLE);
__declspec(dllimport) HANDLE FindWindowExW(HANDLE, HANDLE, const WORD*, const WORD*);
typedef struct { DWORD size; int item[4], button[4]; DWORD state; HANDLE combo, edit, list; } ComboInfo;
__declspec(dllimport) BOOL GetComboBoxInfo(HANDLE, ComboInfo*);
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL PostMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) const WORD *GetCommandLineW(void);

enum { CB_GETCOUNT = 0x146, CB_GETCURSEL, CB_GETITEMDATA = 0x150, CB_SETTOPINDEX = 0x15c,
       CB_FINDSTRINGEXACT = 0x158, LB_GETITEMRECT = 0x198, NO_SCRIPT = 0x800000, NO_VERTICAL = 0x1000000 };
static HANDLE owner;
static unsigned flags, stage, ticks;
static int target, verbose;

static void trace(const char *label, unsigned value) {
    if (!verbose) return;
    char buf[10] = "00000000 ";
    for (int i = 7; i >= 0; --i, value >>= 4) buf[i] = "0123456789abcdef"[value & 15];
    test_out(label);
    test_out(buf);
}

static BOOL __stdcall find_dialog(HANDLE window, LONG_PTR data) {
    if (window != owner && IsWindowVisible(window) && GetDlgItem(window, 0x470))
        *(HANDLE *)data = window;
    return 1;
}

// A hook would change COMDLG32's choice of dialog template. Drive the unmodified
// modal loop, including IsDialogMessage's handling of the list-box click.
static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR id, LONG_PTR lp) {
    if (msg != 0x113) return DefWindowProcW(hwnd, msg, id, lp);
    HANDLE dialog = 0;
    CHECK(++ticks <= 50);
    CHECK(EnumThreadWindows(GetCurrentThreadId(), find_dialog, (LONG_PTR)&dialog));
    if (!dialog) return 0;
    HANDLE family = GetDlgItem(dialog, 0x470);
    CHECK(family && !IsWindowEnabled(owner));
    if (!stage) {
        static const int controls[] = {0x470, 0x471, 0x472, 0x474};
        for (unsigned i = 0; i < 4; ++i) {
            HANDLE combo = GetDlgItem(dialog, controls[i]);
            CHECK(combo);
            int count = SendMessageW(combo, CB_GETCOUNT, 0, 0);
            int index = SendMessageW(combo, CB_GETCURSEL, 0, 0);
            trace("id=", controls[i]);
            trace("count=", count);
            trace("selection=", index);
            CHECK(count > 0);
            if (index >= 0) CHECK(SendMessageW(combo, CB_GETITEMDATA, index, 0) != -1);
            if (i == 3) CHECK(!!IsWindowEnabled(combo) == !(flags & NO_SCRIPT));
        }
        target = SendMessageW(family, CB_FINDSTRINGEXACT, -1, (LONG_PTR)L"Consolas");
        CHECK(target >= 0 && target != SendMessageW(family, CB_GETCURSEL, 0, 0));
        HANDLE list = FindWindowExW(family, 0, L"ComboLBox", 0);
        ComboInfo info = {sizeof(info)};
        CHECK(list && GetComboBoxInfo(family, &info) && info.combo == family && info.list == list);
        CHECK(SendMessageW(family, CB_SETTOPINDEX, target, 0) != -1);
        int r[4];
        CHECK(SendMessageW(list, LB_GETITEMRECT, target, (LONG_PTR)r) != -1);
        CHECK(r[1] >= 0 && r[3] > r[1]);
        LONG_PTR pt = ((r[1] + r[3]) / 2 << 16) | 5;
        stage = 1;
        CHECK(PostMessageW(list, 0x201, 1, pt));
        CHECK(PostMessageW(list, 0x202, 0, pt));
    } else {
        CHECK(stage == 1 && KillTimer(hwnd, id));
        CHECK(SendMessageW(family, CB_GETCURSEL, 0, 0) == target);
        stage = 2;
        CHECK(PostMessageW(dialog, 0x111, 1, (LONG_PTR)GetDlgItem(dialog, 1)));
    }
    return 0;
}

void mainCRTStartup(void) {
    SetProcessDPIAware();
    register_class(L"FontOwner", proc);
    owner = create_window(L"FontOwner", L"Owner", 0);
    int only = -1;
    for (const WORD *p = GetCommandLineW(); *p; ++p) {
        if (*p == ' ' && p[1] >= '0' && p[1] <= '7' && !p[2]) {
            only = p[1] - '0';
            verbose = 1;
        }
    }
    for (int i = 0; i < 8; ++i) {
        if (only >= 0 && only != i) continue;
        flags = 0x10041 | (i & 1 ? NO_VERTICAL : 0) | (i & 2 ? NO_SCRIPT : 0);
        Font font = {.height = -16, .weight = 400, .charset = i & 4 ? 134 : 0};
        const WORD *initial = i & 4 ? L"微软雅黑" : L"Arial";
        for (unsigned j = 0; initial[j]; ++j) font.face[j] = initial[j];
        Choice cf = {.size = sizeof(cf), .owner = owner, .font = &font, .flags = flags,
                     .type = (i & 3) == 1 ? 0x2000 : 0};
        stage = ticks = 0;
        trace("flags=", flags);
        CHECK(SetTimer(owner, 1, 50, 0));
        BOOL ok = ChooseFontW(&cf);
        DWORD error = CommDlgExtendedError();
        trace("result=", ok);
        trace("error=", error);
        trace("points=", cf.points);
        trace("charset=", font.charset);
        if (verbose) test_out("\n");
        CHECK(ok && !error && stage == 2 && IsWindowEnabled(owner));
        CHECK(same_text(font.face, L"Consolas") && cf.points > 0 && font.height < 0);
    }
    CHECK(DestroyWindow(owner));
    test_out("user_font_dialog ok\n");
    ExitProcess(0);
}
