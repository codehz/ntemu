#include "user_window.h"

#define API __declspec(dllimport)
API int GetSystemMetrics(int);
API int GetSystemMetricsForDpi(int, unsigned);
API DWORD GetSysColor(int);
API HANDLE GetSysColorBrush(int);
API BOOL SystemParametersInfoW(unsigned, unsigned, void*, unsigned);
API BOOL SystemParametersInfoForDpi(unsigned, unsigned, void*, unsigned, unsigned);
API HANDLE GetKeyboardLayout(DWORD);
API HANDLE GetDC(HANDLE);
API int ReleaseDC(HANDLE, HANDLE);
API int FillRect(HANDLE, const int*, HANDLE);
API DWORD GetPixel(HANDLE, int, int);

typedef struct {
    int height, width, escapement, orientation, weight;
    unsigned char attributes[8];
    WORD face[32];
} Font;
typedef struct {
    unsigned size;
    int border, scroll_width, scroll_height, caption_width, caption_height;
    Font caption;
    int small_width, small_height;
    Font small;
    int menu_width, menu_height;
    Font menu, status, message;
    int padding;
} Metrics;

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    (void)hwnd;
    (void)wp;
    (void)lp;
    return msg == WM_NCCREATE;
}

void mainCRTStartup(void) {
    HANDLE layout = 0;
    CHECK(SystemParametersInfoW(0x59, 0, &layout, 0) && layout == GetKeyboardLayout(0));
    int work[4];
    CHECK(SystemParametersInfoW(0x30, 0, work, 0));
    CHECK(work[2] - work[0] == GetSystemMetrics(0) && work[3] - work[1] == GetSystemMetrics(1));
    CHECK(GetSystemMetrics(11) > GetSystemMetrics(49) && GetSystemMetrics(49) > 0);
    CHECK(GetSystemMetrics(32) > GetSystemMetrics(5) && GetSystemMetrics(5) > 0);
    CHECK(GetSystemMetrics(4) > GetSystemMetrics(51) && GetSystemMetrics(51) > 0);
    CHECK(GetSystemMetricsForDpi(11, 192) == 2 * GetSystemMetricsForDpi(11, 96));
    CHECK(GetSystemMetricsForDpi(11, 108) > GetSystemMetricsForDpi(11, 96));
    Metrics m;
    m.size = sizeof(m);
    CHECK(SystemParametersInfoW(0x29, sizeof(m), &m, 0));
    CHECK(m.caption_width == GetSystemMetrics(30) && m.caption_height == GetSystemMetrics(31));
    CHECK(m.scroll_width == GetSystemMetrics(2) && m.menu_height == GetSystemMetrics(55));
    CHECK(m.padding == GetSystemMetrics(92) && m.message.height < 0 && m.message.face[0]);
    CHECK(SystemParametersInfoForDpi(0x29, sizeof(m), &m, 0, 192));
    CHECK(m.scroll_height == GetSystemMetricsForDpi(3, 192) && m.caption.face[0]);
    m.size = sizeof(m) - 4;
    m.padding = 0x12345678;
    CHECK(SystemParametersInfoW(0x29, m.size, &m, 0) && m.padding == 0x12345678);
    m.size = 4;
    CHECK(!SystemParametersInfoW(0x29, m.size, &m, 0));

    CHECK(GetSysColor(5) != GetSysColor(8) && GetSysColor(13) != GetSysColor(14));
    CHECK(!GetSysColorBrush(-1) && !GetSysColorBrush(31));
    register_class(L"Metrics", proc);
    HANDLE hwnd = create_window(L"Metrics", L"Metrics", 0);
    HANDLE dc = GetDC(hwnd);
    CHECK(dc);
    int rect[] = {0, 0, 4, 4};
    for (int i = 0; i <= 30; ++i) {
        HANDLE brush = GetSysColorBrush(i);
        CHECK(brush && FillRect(dc, rect, brush));
        CHECK(GetPixel(dc, 1, 1) == GetSysColor(i));
    }
    CHECK(ReleaseDC(hwnd, dc) && DestroyWindow(hwnd));
    CHECK(UnregisterClassW(L"Metrics", instance));
    test_out("user_metrics ok\n");
    ExitProcess(0);
}
