#include "user_window.h"

#define API __declspec(dllimport)
API const char* GetCommandLineA(void);
API BOOL SetProcessDpiAwarenessContext(HANDLE);
API unsigned GetDpiForWindow(HANDLE);
API int GetSystemMetricsForDpi(int, unsigned);
API BOOL AdjustWindowRectExForDpi(int*, DWORD, BOOL, DWORD, unsigned);
API HANDLE CreateDialogIndirectParamW(HANDLE, const WORD*, HANDLE, WNDPROC, LONG_PTR);
API BOOL MapDialogRect(HANDLE, int*);
API BOOL GetWindowRect(HANDLE, int*);
API BOOL GetClientRect(HANDLE, int*);
API BOOL ClientToScreen(HANDLE, int*);
API HANDLE GetDlgItem(HANDLE, int);
API LONG_PTR SendMessageW(HANDLE, DWORD, ULONG_PTR, LONG_PTR);
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API int GetObjectW(HANDLE, int, void*);
API HANDLE SelectObject(HANDLE, HANDLE);
API BOOL GetTextMetricsW(HANDLE, int*);
API BOOL GetTextExtentPoint32W(HANDLE, const WORD*, int, int*);

// Hidden, fixed-size DLGTEMPLATEEX. Use the zh-CN string dialog's DLU grid
// and last button, with no application WM_INITDIALOG resizing.
static const __declspec(align(4)) WORD layout[] = {
    1, 0xffff, 0, 0, 0, 0, 0x1c4, 0x80c8, 1, 32, 24, 252, 84,
    0, 0, 'D', 0, 9, 0, 0x8600,
    'M','i','c','r','o','s','o','f','t',' ','Y','a','H','e','i',' ','U','I',0, 0,
    0, 0, 0, 0, 1, 0x5001, 142, 64, 50, 14, 1, 0, 0xffff, 0x80, 'O','K',0, 0
};

static void pair(const char* label, int a, int b) {
    char buf[16];
    test_out(label);
    for (int i = 0; i < 2; ++i) {
        int n = i ? b : a;
        char* s = buf + sizeof(buf);
        *--s = 0;
        *--s = i ? ' ' : ',';
        do { *--s = '0' + n % 10; } while ((n /= 10));
        test_out(s);
    }
}

void mainCRTStartup(void) {
    CHECK(SetProcessDpiAwarenessContext((HANDLE)-4));
    HANDLE dlg = CreateDialogIndirectParamW(GetModuleHandleW(0), layout, 0, 0, 0);
    CHECK(dlg);
    unsigned dpi = GetDpiForWindow(dlg);
    int map[] = {4, 8, 252, 84}, button[] = {142, 64, 50, 14};
    int w[4], c[4], p[2] = {0}, r[4];
    CHECK(MapDialogRect(dlg, map) && MapDialogRect(dlg, button));
    CHECK(GetWindowRect(dlg, w) && GetClientRect(dlg, c) && ClientToScreen(dlg, p));
    CHECK(GetWindowRect(GetDlgItem(dlg, 1), r));
    CHECK(r[0] - p[0] == button[0] && r[1] - p[1] == button[1]);
    CHECK(r[2] - r[0] == button[2] && r[3] - r[1] == button[3]);
    int adj[] = {0, 0, map[2], map[3]};
    CHECK(AdjustWindowRectExForDpi(adj, 0x80c801c4, 0, 1, dpi));
    CHECK(w[2] - w[0] == adj[2] - adj[0] && w[3] - w[1] == adj[3] - adj[1]);

    HANDLE dc = GetDC(dlg), font = (HANDLE)SendMessageW(dlg, 0x31, 0, 0);
    int lf[23], tm[15], size[2];
    CHECK(dc && font && GetObjectW(font, sizeof(lf), lf) == sizeof(lf));
    HANDLE old = SelectObject(dc, font);
    CHECK(old && GetTextMetricsW(dc, tm));
    CHECK(GetTextExtentPoint32W(dc, L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 52, size));
    CHECK(SelectObject(dc, old) == font && ReleaseDC(dlg, dc));
    CHECK(tm[0] == tm[1] + tm[2] && size[1] == tm[0] && map[1] == tm[0]);
    CHECK(lf[0] == -(int)((9 * dpi + 36) / 72));
    CHECK(c[2] == map[2] && c[3] == map[3]);
    CHECK(p[0] - w[0] == -adj[0] && p[1] - w[1] == -adj[1]);
    // Independent Win11 AdjustWindowRectExForDpi samples, left/top insets.
    if (dpi >= 96 && dpi <= 192 && dpi % 24 == 0) {
        static const int border[] = {8, 9, 11, 12, 13}, top[] = {31, 38, 45, 52, 58};
        int i = (dpi - 96) / 24;
        CHECK(-adj[0] == border[i] && -adj[1] == top[i]);
        CHECK(GetSystemMetricsForDpi(32, dpi) + GetSystemMetricsForDpi(92, dpi) == border[i]);
        CHECK(GetSystemMetricsForDpi(4, dpi) == top[i] - border[i]);
        static const int ascent[] = {13, 16, 19, 22, 25}, descent[] = {4, 4, 5, 6, 6};
        CHECK(tm[1] == ascent[i] && tm[2] == descent[i]);
        CHECK(tm[3] == tm[0] + lf[0] && !tm[4]);
        CHECK(map[3] == (84 * (ascent[i] + descent[i]) + 4) / 8);
    }
    static const struct { DWORD style, ex; } cases[] = {
        {0x80cf0000, 0}, {0x80c80000, 0x80}, {0x80c80000, 0x200},
        {WS_POPUP, 1}, {WS_POPUP | 0x800000, 0}, {WS_POPUP | 0x400000, 0x20000}
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        DWORD style = cases[i].style, ex = cases[i].ex;
        int bounds[] = {0, 0, 360, 180}, client[4];
        CHECK(AdjustWindowRectExForDpi(bounds, style, 0, ex, dpi));
        HANDLE window = CreateWindowExW(ex, L"Static", L"", style, 0, 0,
            bounds[2] - bounds[0], bounds[3] - bounds[1], 0, 0, GetModuleHandleW(0), 0);
        CHECK(window && GetClientRect(window, client));
        CHECK(client[2] == 360 && client[3] == 180);
        CHECK(DestroyWindow(window));
    }
    const char* args = GetCommandLineA();
    const char* option = " --dpi=";
    for (; *args; ++args) {
        int i = 0;
        while (option[i] && option[i] == args[i]) ++i;
        if (option[i]) continue;
        unsigned expected = 0;
        while (args[i] >= '0' && args[i] <= '9') expected = 10 * expected + (args[i++] - '0');
        CHECK(expected == dpi);
        pair("dpi,em=", dpi, -lf[0]);
        pair("frame,padding=", GetSystemMetricsForDpi(32, dpi), GetSystemMetricsForDpi(92, dpi));
        pair("adjust=", -adj[0], -adj[1]);
        pair("origin=", p[0] - w[0], p[1] - w[1]);
        pair("outer=", w[2] - w[0], w[3] - w[1]);
        pair("client=", c[2], c[3]);
        pair("mapped=", map[2], map[3]);
        pair("unit=", map[0], map[1]);
        pair("ascent,descent=", tm[1], tm[2]);
        pair("leading=", tm[3], tm[4]);
        pair("extent=", size[0], size[1]);
        test_out("\n");
    }
    CHECK(DestroyWindow(dlg));
    test_out("user_dlu ok\n");
    ExitProcess(0);
}
