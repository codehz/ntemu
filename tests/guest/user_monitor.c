#include "user_window.h"

typedef struct { int x, y; } Point;
typedef struct { int left, top, right, bottom; } Rect;
typedef struct { DWORD size; Rect bounds, work; DWORD flags; WORD device[32]; } MonitorInfo;
typedef BOOL (__stdcall *MonitorProc)(HANDLE, HANDLE, Rect*, LONG_PTR);
__declspec(dllimport) HANDLE MonitorFromWindow(HANDLE, DWORD);
__declspec(dllimport) HANDLE MonitorFromPoint(Point, DWORD);
__declspec(dllimport) HANDLE MonitorFromRect(const Rect*, DWORD);
__declspec(dllimport) BOOL GetMonitorInfoW(HANDLE, MonitorInfo*);
__declspec(dllimport) BOOL EnumDisplayMonitors(HANDLE, const Rect*, MonitorProc, LONG_PTR);
__declspec(dllimport) unsigned GetDpiForSystem(void);
__declspec(dllimport) unsigned GetDpiForWindow(HANDLE);
__declspec(dllimport) int GetSystemMetrics(int);

static unsigned count;
static HANDLE primary;
static BOOL __stdcall visit(HANDLE monitor, HANDLE dc, Rect* rect, LONG_PTR data) {
    CHECK(!dc && rect && monitor);
    CHECK(data == (LONG_PTR)&count);
    MonitorInfo info;
    info.size = sizeof(info);
    CHECK(GetMonitorInfoW(monitor, &info));
    CHECK(info.device[0] && info.bounds.left == rect->left && info.bounds.top == rect->top);
    CHECK(info.bounds.right == rect->right && info.bounds.bottom == rect->bottom);
    CHECK((info.flags & 1) == (monitor == primary));
    ++count;
    return 1;
}

static BOOL __stdcall stop(HANDLE monitor, HANDLE dc, Rect* rect, LONG_PTR data) {
    CHECK(monitor == primary && !dc && data == 42);
    CHECK(rect->left == 1 && rect->top == 2 && rect->right == 4 && rect->bottom == 5);
    ++count;
    return 0;
}

static LONG_PTR __stdcall proc(HANDLE hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    return msg == WM_NCCREATE;
}

void mainCRTStartup(void) {
    Point origin = {0, 0};
    Rect clip = {1, 2, 4, 5};
    primary = MonitorFromPoint(origin, 0);
    CHECK(primary && MonitorFromRect(&clip, 0) == primary);
    MonitorInfo info;
    info.size = sizeof(info);
    CHECK(GetMonitorInfoW(primary, &info) && (info.flags & 1));
    CHECK(info.bounds.right - info.bounds.left == GetSystemMetrics(0));
    CHECK(info.bounds.bottom - info.bounds.top == GetSystemMetrics(1));
    CHECK(info.work.right > info.work.left && info.work.bottom > info.work.top);
    CHECK(!GetMonitorInfoW(0, &info));
    CHECK(EnumDisplayMonitors(0, 0, visit, (LONG_PTR)&count));
    CHECK(count && count == (unsigned)GetSystemMetrics(80));
    count = 0;
    CHECK(!EnumDisplayMonitors(0, &clip, stop, 42) && count == 1);
    register_class(L"NtemuMonitor", proc);
    HANDLE hwnd = create_window(L"NtemuMonitor", L"Monitor", 0);
    CHECK(MonitorFromWindow(hwnd, 2) == primary);
    CHECK(GetDpiForSystem() >= 96 && GetDpiForWindow(hwnd) == GetDpiForSystem());
    CHECK(DestroyWindow(hwnd));
    CHECK(!GetDpiForWindow(hwnd));
    CHECK(UnregisterClassW(L"NtemuMonitor", instance));
    test_out("user_monitor ok\n");
    ExitProcess(0);
}
