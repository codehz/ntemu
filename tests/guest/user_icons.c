#include "user_window.h"
#include "animated_cursor.h"

#define API __declspec(dllimport)
API HANDLE LoadCursorW(HANDLE, const WORD*);
API HANDLE SetCursor(HANDLE);
API HANDLE GetCursor(void);
API int ShowCursor(BOOL);
API HANDLE LoadIconW(HANDLE, const WORD*);
API HANDLE LoadImageW(HANDLE, const WORD*, unsigned, int, int, unsigned);
API BOOL DestroyCursor(HANDLE);
API BOOL DestroyIcon(HANDLE);
typedef struct { DWORD icon, x, y; HANDLE mask, color; } IconInfo;
API BOOL GetIconInfo(HANDLE, IconInfo*);
API int LookupIconIdFromDirectoryEx(void*, BOOL, int, int, unsigned);
API BOOL DrawIconEx(HANDLE, int, int, HANDLE, int, int, unsigned, HANDLE, unsigned);
API HANDLE CreateCompatibleDC(HANDLE);
API HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
API HANDLE SelectObject(HANDLE, HANDLE);
API BOOL DeleteObject(HANDLE);
API BOOL DeleteDC(HANDLE);
API DWORD GetPixel(HANDLE, int, int);
API HANDLE CreateMenu(void);
API BOOL DestroyMenu(HANDLE);
API BOOL IsMenu(HANDLE);
API LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
API BOOL SetWindowContextHelpId(HANDLE, DWORD);
API DWORD GetWindowContextHelpId(HANDLE);

#define RES(id) ((const WORD*)(ULONG_PTR)(id))

API HANDLE CreateCursor(HANDLE, int, int, int, int, const void*, const void*);
API HANDLE CreateIconIndirect(const IconInfo*);

void mainCRTStartup(void) {
    // RT_GROUP_ICON: same size, increasing color depth, then a larger icon.
    WORD group[] = {0, 1, 4,
                    0x1010, 16, 1, 4, 296, 0, 1,
                    0x1010, 0, 1, 8, 1384, 0, 2,
                    0x1010, 0, 1, 32, 1128, 0, 3,
                    0x2020, 0, 1, 8, 2216, 0, 4};
    CHECK(LookupIconIdFromDirectoryEx(group, 1, 16, 16, 0) == 3);
    CHECK(LookupIconIdFromDirectoryEx(group, 1, 32, 32, 0) == 4);

    HANDLE arrow = LoadCursorW(0, RES(32512));
    HANDLE app = LoadIconW(0, RES(32512));
    HANDLE hand = LoadCursorW(0, RES(32649));
    HANDLE warning = LoadIconW(0, RES(32515));
    CHECK(arrow && app && arrow != app);
    CHECK(hand && hand != arrow && warning && warning != app);
    CHECK(!IsMenu(arrow) && !IsWindow(app));
    CHECK(LoadCursorW(0, RES(32512)) == arrow);
    CHECK(LoadIconW(0, RES(32512)) == app);
    CHECK(LoadImageW(0, RES(32512), 1, 16, 16, 0x8000) == app);
    CHECK(!LoadIconW(0, RES(32649)));
    CHECK(!LoadCursorW(0, RES(1234)));

    HANDLE previous = GetCursor();
    CHECK(SetCursor(arrow) == previous && GetCursor() == arrow);
    CHECK(SetCursor(hand) == arrow && SetCursor(hand) == hand);
    CHECK(!SetCursor((HANDLE)((ULONG_PTR)hand ^ 0x10000)) && GetLastError() == 1402);
    CHECK(GetCursor() == hand && SetCursor(0) == hand && !GetCursor());
    CHECK(!SetCursor(arrow) && GetCursor() == arrow);
    int hidden = ShowCursor(0);
    CHECK(ShowCursor(0) == hidden - 1 && GetCursor() == arrow);
    CHECK(ShowCursor(1) == hidden && ShowCursor(1) == hidden + 1);
    CHECK(SetCursor(previous) == arrow);

    HANDLE menu = CreateMenu();
    CHECK(menu && !DestroyIcon(menu) && IsMenu(menu));
    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    instance = GetModuleHandleW(0);
    wc.hInstance = instance;
    wc.hCursor = hand;
    wc.lpszClassName = L"CursorWindow";
    CHECK(RegisterClassExW(&wc));
    HANDLE target = create_window(wc.lpszClassName, L"", 0);
    SetCursor(arrow);
    SendMessageW(target, 0x20, (ULONG_PTR)target, 0x02000001); // WM_SETCURSOR, HTCLIENT
    CHECK(GetCursor() == hand);
    SendMessageW(target, 0x20, (ULONG_PTR)target, 0x02000002); // HTCAPTION
    CHECK(GetCursor() == arrow);
    CHECK(DestroyWindow(target));
    register_class(L"IconWindow", DefWindowProcW);
    HANDLE hwnd = create_window(L"IconWindow", L"", 0);
    CHECK(!GetWindowContextHelpId(hwnd) && SetWindowContextHelpId(hwnd, 0x80001001));
    CHECK(GetWindowContextHelpId(hwnd) == 0x80001001);
    CHECK(!SendMessageW(hwnd, 0x80, 0, (LONG_PTR)warning));
    CHECK(!SendMessageW(hwnd, 0x80, 1, (LONG_PTR)app));
    CHECK((HANDLE)SendMessageW(hwnd, 0x7f, 0, 0) == warning);
    CHECK((HANDLE)SendMessageW(hwnd, 0x7f, 1, 0) == app);
    CHECK(!SendMessageW(hwnd, 0x80, 0, (LONG_PTR)menu));
    CHECK((HANDLE)SendMessageW(hwnd, 0x80, 0, 0) == warning);
    CHECK(!SendMessageW(hwnd, 0x7f, 0, 0));
    CHECK(DestroyWindow(hwnd));
    hwnd = create_window(L"IconWindow", L"", 0);
    CHECK(!GetWindowContextHelpId(hwnd) && !SendMessageW(hwnd, 0x7f, 1, 0));
    CHECK(DestroyWindow(hwnd));
    CHECK(DestroyMenu(menu));
    CHECK(!DestroyMenu(arrow) && !DestroyCursor((HANDLE)((ULONG_PTR)arrow ^ 0x10000)));
    CHECK(DestroyCursor(arrow) && DestroyIcon(app));
    CHECK(LoadCursorW(0, RES(32512)) == arrow);
    CHECK(LoadIconW(0, RES(32512)) == app);
    // RT_ICON: bottom-up BGRA, double height includes the AND mask.
    DWORD resource[] = {40, 2, 4, 0x200001, 0, 16, 0, 0, 0, 0,
                        0xff0000ff, 0xffffffff, 0xffff0000, 0xff00ff00, 0, 0};
    HANDLE icon = CreateIconFromResourceEx(resource, sizeof(resource), 1, 0x30000, 2, 2, 0);
    IconInfo info = {0};
    CHECK(icon && GetIconInfo(icon, &info) && info.icon);
    CHECK(DeleteObject(info.mask) && DeleteObject(info.color));
    HANDLE dc = CreateCompatibleDC(0), bitmap = CreateBitmap(4, 4, 1, 32, 0);
    HANDLE old = SelectObject(dc, bitmap);
    CHECK(old && DrawIconEx(dc, 0, 0, icon, 4, 4, 0, 0, 3));
    CHECK(GetPixel(dc, 0, 0) == 0xff && GetPixel(dc, 3, 0) == 0xff00);
    CHECK(GetPixel(dc, 0, 3) == 0xff0000 && GetPixel(dc, 3, 3) == 0xffffff);
    CHECK(DestroyIcon(icon) && !DestroyIcon(icon));

    // Overlay the white quadrant with straight-alpha edges. The mask is
    // black even for the transparent pixel and must not affect DI_NORMAL.
    resource[10] = 0x40ff0000;
    resource[11] = 0x804080c0;
    resource[12] = 0x00ff00ff;
    resource[13] = 0x8000ffff;
    icon = CreateIconFromResourceEx(resource, sizeof(resource), 1, 0x30000, 2, 2, 0);
    CHECK(icon && DrawIconEx(dc, 2, 2, icon, 2, 2, 0, 0, 3));
    CHECK(GetPixel(dc, 2, 2) == 0xffffff && GetPixel(dc, 3, 2) == 0xffff7f);
    CHECK(GetPixel(dc, 2, 3) == 0xbfbfff && GetPixel(dc, 3, 3) == 0xdfbf9f);
    CHECK(DrawIconEx(dc, 0, 0, icon, 2, 2, 0, 0, 2));
    CHECK(GetPixel(dc, 1, 1) == 0xc08040 && DestroyIcon(icon));
    CHECK(SelectObject(dc, old) == bitmap && DeleteObject(bitmap) && DeleteDC(dc));
    // A monochrome cursor exposes one double-height AND/XOR bitmap. The
    // first four pixels are black, white, transparent, and inverted.
    unsigned char and_plane[] = {0x30, 0, 0xff, 0};
    unsigned char xor_plane[] = {0x50, 0, 0, 0};
    HANDLE mono = CreateCursor(0, 1, 1, 4, 2, and_plane, xor_plane);
    CHECK(mono && GetIconInfo(mono, &info) && !info.icon && info.x == 1 && info.y == 1);
    CHECK(info.mask && !info.color && DeleteObject(info.mask));
    DWORD fill[] = {0x123456, 0x123456, 0x123456, 0x123456};
    dc = CreateCompatibleDC(0);
    bitmap = CreateBitmap(4, 1, 1, 32, fill);
    old = SelectObject(dc, bitmap);
    CHECK(old && DrawIconEx(dc, 0, 0, mono, 4, 2, 0, 0, 3));
    CHECK(GetPixel(dc, 0, 0) == 0 && GetPixel(dc, 1, 0) == 0xffffff);
    CHECK(GetPixel(dc, 2, 0) == 0x563412 && GetPixel(dc, 3, 0) == 0xa9cbed);
    CHECK(SelectObject(dc, old) == bitmap && DeleteObject(bitmap) && DeleteDC(dc));
    DWORD colors[] = {0xffff0000, 0x8000ff00, 0xff0000ff, 0};
    IconInfo source = {0, 1, 0, CreateBitmap(2, 2, 1, 1, 0), CreateBitmap(2, 2, 1, 32, colors)};
    HANDLE custom = CreateIconIndirect(&source);
    CHECK(custom && DeleteObject(source.mask) && DeleteObject(source.color));
    CHECK(GetIconInfo(custom, &info) && !info.icon && info.x == 1 && !info.y);
    CHECK(DeleteObject(info.mask) && DeleteObject(info.color));
    CHECK(SetCursor(mono) == arrow && GetCursor() == mono);
    CHECK(SetCursor(custom) == mono && GetCursor() == custom);
    CHECK(DestroyCursor(mono) && !SetCursor(mono) && GetCursor() == custom);
    CHECK(SetCursor(arrow) == custom && DestroyCursor(custom));
    CHECK(!SetCursor(custom) && GetCursor() == arrow);
    typedef HANDLE (*FrameInfo)(HANDLE, DWORD, DWORD, DWORD*, DWORD*);
    FrameInfo get_frame = (FrameInfo)GetProcAddress(GetModuleHandleA("user32.dll"), "GetCursorFrameInfo");
    DWORD rate = 1, steps = 0;
    CHECK(get_frame && get_frame(arrow, 0, 0, &rate, &steps) == arrow && !rate && steps == 1);
    HANDLE ani = animated_cursor();
    CHECK(ani && SetCursor(ani) == arrow && GetCursor() == ani);
    HANDLE first = get_frame(ani, 0, 0, &rate, &steps);
    CHECK(first && first != ani && rate == 6 && steps == 4);
    CHECK(GetIconInfo(first, &info) && info.x == 5 && info.y == 7);
    CHECK(DeleteObject(info.mask) && DeleteObject(info.color));
    HANDLE second = get_frame(ani, 0, 1, &rate, &steps);
    CHECK(second && second != first && rate == 12 && steps == 4);
    CHECK(get_frame(ani, 0, 3, &rate, &steps) == second && rate == 18);
    CHECK(!get_frame(ani, 0, 4, &rate, &steps));
    CHECK(GetIconInfo(ani, &info) && info.x == 5 && info.y == 7);
    CHECK(DeleteObject(info.mask) && DeleteObject(info.color));
    dc = CreateCompatibleDC(0);
    bitmap = CreateBitmap(24, 24, 1, 32, 0);
    old = SelectObject(dc, bitmap);
    CHECK(old && DrawIconEx(dc, 0, 0, ani, 24, 24, 0, 0, 3) && GetPixel(dc, 5, 7) == 0xff8800);
    CHECK(DrawIconEx(dc, 0, 0, ani, 24, 24, 1, 0, 3) && GetPixel(dc, 7, 7) == 0x0066ff);
    CHECK(!DrawIconEx(dc, 0, 0, ani, 24, 24, 4, 0, 3));
    CHECK(SelectObject(dc, old) == bitmap && DeleteObject(bitmap) && DeleteDC(dc));
    CHECK(SetCursor(arrow) == ani && DestroyCursor(ani));
    CHECK(!SetCursor(first) && !GetIconInfo(second, &info) && !SetCursor(ani) && GetCursor() == arrow);
    // Exercise the original USER32 file decoder, not just resource creation.
    DWORD size, written;
    void* resource_data = animation_resource(&size);
    HANDLE file = CreateFileA("C:\\ntemu-cursor.ani", 0x40000000, 0, 0, 1, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE && WriteFile(file, resource_data, size, &written, 0));
    CHECK(written == size && CloseHandle(file));
    ani = LoadImageW(0, L"C:\\ntemu-cursor.ani", 2, 24, 24, 0x10);
    CHECK(DeleteFileA("C:\\ntemu-cursor.ani"));
    CHECK(ani && get_frame(ani, 0, 2, &rate, &steps) && rate == 9 && steps == 4);
    CHECK(DestroyCursor(ani));
    test_out("user_icons ok\n");
    ExitProcess(0);
}
