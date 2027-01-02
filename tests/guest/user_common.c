#include "user_window.h"

typedef HANDLE HWND;
typedef struct { DWORD size, classes; } INITCOMMONCONTROLSEX;
typedef struct { DWORD size, major, minor, build, platform; } DLLVERSIONINFO;
__declspec(dllimport) LONG_PTR SendMessageW(HWND, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) LONG_PTR DefWindowProcW(HWND, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) BOOL FreeLibrary(HANDLE);
__declspec(dllimport) BOOL InitCommonControlsEx(const INITCOMMONCONTROLSEX*);
__declspec(dllimport) HANDLE ImageList_Create(int, int, unsigned, int, int);
__declspec(dllimport) int ImageList_Add(HANDLE, HANDLE, HANDLE);
__declspec(dllimport) int ImageList_GetImageCount(HANDLE);
__declspec(dllimport) BOOL ImageList_GetIconSize(HANDLE, int*, int*);
__declspec(dllimport) BOOL ImageList_Remove(HANDLE, int);
__declspec(dllimport) BOOL ImageList_Destroy(HANDLE);
__declspec(dllimport) HANDLE CreateBitmap(int, int, unsigned, unsigned, const void*);
__declspec(dllimport) BOOL DeleteObject(HANDLE);
__declspec(dllimport) BOOL IsThemeActive(void);
__declspec(dllimport) HANDLE OpenThemeData(HWND, const WORD*);
__declspec(dllimport) HANDLE GetWindowTheme(HWND);
__declspec(dllimport) DWORD GetThemeSysColor(HANDLE, int);
__declspec(dllimport) DWORD GetSysColor(int);
__declspec(dllimport) long SetWindowTheme(HWND, const WORD*, const WORD*);
__declspec(dllimport) const char* GetCommandLineA(void);
__declspec(dllimport) int lstrcmpA(const char*, const char*);
static BOOL themed;

static HWND control(HWND parent, const WORD* name, DWORD style, int id) {
    HWND hwnd = CreateWindowExW(0, name, L"", WS_CHILD | style, 0, 0, 320, 180,
                                parent, (HANDLE)(ULONG_PTR)id, instance, 0);
    CHECK(hwnd && IsWindow(hwnd));
    return hwnd;
}

#include "user_common_extra.h"

static void initialize_controls(void) {
    HANDLE dll = LoadLibraryW(L"comctl32.dll");
    CHECK(dll);
    long (*version)(DLLVERSIONINFO*) = GetProcAddress(dll, "DllGetVersion");
    DLLVERSIONINFO info = {sizeof(info), 0, 0, 0, 0};
    CHECK(version && version(&info) == 0);
#ifdef COMMON_V6
    CHECK(info.major == 6);
#else
    CHECK(info.major == 5);
#endif
    INITCOMMONCONTROLSEX init = {sizeof(init), 0xff}; // ICC_WIN95_CLASSES
    CHECK(InitCommonControlsEx(&init));
    CHECK(FreeLibrary(dll));
}

static HANDLE make_images(void) {
    HANDLE images = ImageList_Create(16, 12, 0x20, 1, 1); // ILC_COLOR32
    CHECK(images && ImageList_GetImageCount(images) == 0);
    int width, height;
    CHECK(ImageList_GetIconSize(images, &width, &height) && width == 16 && height == 12);
    // A single strip adds two icons, growing past the initial allocation.
    HANDLE strip = CreateBitmap(32, 12, 1, 32, 0);
    CHECK(strip && ImageList_Add(images, strip, 0) == 0);
    CHECK(DeleteObject(strip));
    CHECK(ImageList_GetImageCount(images) == 2);
    return images;
}

typedef struct {
    unsigned mask;
    HANDLE item;
    unsigned state, state_mask;
    WORD* text;
    int capacity, image, selected_image, children;
    LONG_PTR data;
} TVITEMW;

static BOOL selected;
static LONG_PTR parent_proc(HWND hwnd, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    if (msg == 0x4e && wp == 1) {
        const struct { HWND source; ULONG_PTR id; int code; } *header = (void*)lp;
        if (header->code == -451) selected = 1; // TVN_SELCHANGEDW, not TVN_SELCHANGEDA
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_tree(HWND parent, HANDLE images) {
    HWND tree = control(parent, L"SysTreeView32", 3, 1); // TVS_HASBUTTONS | TVS_HASLINES
    if (themed) {
        CHECK(GetWindowTheme(tree));
        HANDLE ux = GetModuleHandleA("uxtheme.dll");
        BYTE (*should_dark)(void) = GetProcAddress(ux, (const char*)132);
        BYTE (*allow)(HWND, BYTE) = GetProcAddress(ux, (const char*)133);
        BYTE (*allowed)(HWND) = GetProcAddress(ux, (const char*)137);
        unsigned (*prefer)(unsigned) = GetProcAddress(ux, (const char*)135);
        CHECK(should_dark && allow && allowed && prefer);
        // A dark system palette is not an application or window opt-in.
        CHECK(!allowed(tree) && prefer(3) == 0 && !should_dark());
        HWND other = control(parent, L"Button", 0, 9);
        CHECK(!should_dark() && DestroyWindow(other));
        CHECK(prefer(2) == 3 && should_dark());
        allow(tree, 1);
        CHECK(allowed(tree));
        CHECK(SetWindowTheme(tree, L"Explorer", 0) == 0 && GetWindowTheme(tree));
        allow(tree, 0);
        CHECK(!allowed(tree));
        CHECK(prefer(0) == 2);
    }
    CHECK(!SendMessageW(tree, 0x1109, 0, (LONG_PTR)images)); // TVM_SETIMAGELIST
    CHECK(SendMessageW(tree, 0x1108, 0, 0) == (LONG_PTR)images);
    struct { HANDLE parent, after; TVITEMW node; } insert;
    test_zero(&insert, sizeof(insert));
    insert.after = (HANDLE)-65534; // TVI_LAST
    insert.node.mask = 3; // TVIF_TEXT | TVIF_IMAGE
    insert.node.text = L"Root";
    HANDLE root = (HANDLE)SendMessageW(tree, 0x1132, 0, (LONG_PTR)&insert); // TVM_INSERTITEMW
    CHECK(root);
    insert.parent = root;
    insert.node.text = L"Child";
    insert.node.image = 1;
    LONG_PTR child = SendMessageW(tree, 0x1132, 0, (LONG_PTR)&insert);
    CHECK(child && child != (LONG_PTR)root);
    CHECK(SendMessageW(tree, 0x1105, 0, 0) == 2); // TVM_GETCOUNT
    CHECK(SendMessageW(tree, 0x1102, 2, (LONG_PTR)root)); // TVM_EXPAND, TVE_EXPAND
    CHECK(SendMessageW(tree, 0x110a, 6, (LONG_PTR)root) == child); // TVGN_NEXTVISIBLE
    CHECK(SendMessageW(tree, 0x110b, 9, child)); // TVM_SELECTITEM, TVGN_CARET
    CHECK(SendMessageW(tree, 0x110a, 9, 0) == child);
    CHECK(selected);
    WORD text[32];
    TVITEMW item;
    test_zero(&item, sizeof(item));
    item.mask = 3;
    item.item = (HANDLE)child;
    item.text = text;
    item.capacity = 32;
    CHECK(SendMessageW(tree, 0x113e, 0, (LONG_PTR)&item)); // TVM_GETITEMW
    CHECK(item.image == 1 && same_text(text, L"Child"));
    CHECK(SendMessageW(tree, 0x1101, 0, (LONG_PTR)root)); // TVM_DELETEITEM removes subtree
    CHECK(!SendMessageW(tree, 0x1105, 0, 0));
    CHECK(DestroyWindow(tree));
}

typedef struct {
    unsigned mask;
    int format, width;
    WORD* text;
    int capacity, subitem, image, order, minimum, default_width, ideal;
} LVCOLUMNW;

typedef struct {
    unsigned mask;
    int row, subitem;
    unsigned state, state_mask;
    WORD* text;
    int capacity, image;
    LONG_PTR data;
    int indent, group;
    unsigned columns;
    unsigned* indices;
    int* formats;
    int group_index;
} LVITEMW;

static void test_list(HWND parent, HANDLE images) {
    HWND list = control(parent, L"SysListView32", 1 | 0x40, 2); // LVS_REPORT | LVS_SHAREIMAGELISTS
    CHECK(!SendMessageW(list, 0x1003, 1, (LONG_PTR)images)); // LVM_SETIMAGELIST, LVSIL_SMALL
    CHECK(SendMessageW(list, 0x1002, 1, 0) == (LONG_PTR)images);
    LVCOLUMNW col;
    test_zero(&col, sizeof(col));
    col.mask = 6; // LVCF_WIDTH | LVCF_TEXT
    col.width = 100;
    col.text = L"Name";
    CHECK(SendMessageW(list, 0x1061, 0, (LONG_PTR)&col) == 0); // LVM_INSERTCOLUMNW
    col.text = L"Value";
    CHECK(SendMessageW(list, 0x1061, 1, (LONG_PTR)&col) == 1);
    HWND header = (HWND)SendMessageW(list, 0x101f, 0, 0); // LVM_GETHEADER
    CHECK(header && IsWindow(header));
    if (themed) CHECK(GetWindowTheme(list) && GetWindowTheme(header));
    CHECK(SendMessageW(header, 0x1200, 0, 0) == 2); // HDM_GETITEMCOUNT
    CHECK(SendMessageW(list, 0x101e, 1, 140)); // LVM_SETCOLUMNWIDTH
    struct { int left, top, right, bottom; } rect;
    CHECK(SendMessageW(header, 0x1207, 1, (LONG_PTR)&rect)); // HDM_GETITEMRECT
    CHECK(rect.left == 100 && rect.right == 240);

    LVITEMW row;
    test_zero(&row, sizeof(row));
    row.mask = 3; // LVIF_TEXT | LVIF_IMAGE
    row.text = L"Key";
    row.image = 1;
    CHECK(SendMessageW(list, 0x104d, 0, (LONG_PTR)&row) == 0); // LVM_INSERTITEMW
    CHECK(SendMessageW(list, 0x1004, 0, 0) == 1);
    row.subitem = 1;
    row.text = L"Data";
    CHECK(SendMessageW(list, 0x1074, 0, (LONG_PTR)&row)); // LVM_SETITEMTEXTW
    WORD text[32];
    row.text = text;
    row.capacity = 32;
    CHECK(SendMessageW(list, 0x1073, 0, (LONG_PTR)&row) == 4); // LVM_GETITEMTEXTW
    CHECK(same_text(text, L"Data"));
    row.subitem = 0;
    CHECK(SendMessageW(list, 0x1073, 0, (LONG_PTR)&row) == 3 && same_text(text, L"Key"));
    row.state = row.state_mask = 2; // LVIS_SELECTED
    CHECK(SendMessageW(list, 0x102b, 0, (LONG_PTR)&row)); // LVM_SETITEMSTATE
    CHECK(SendMessageW(list, 0x1032, 0, 0) == 1); // LVM_GETSELECTEDCOUNT
    CHECK(SendMessageW(list, 0x1008, 0, 0)); // LVM_DELETEITEM
    CHECK(!SendMessageW(list, 0x1004, 0, 0) && !SendMessageW(list, 0x1032, 0, 0));
    CHECK(DestroyWindow(list) && !IsWindow(header));
}

#ifdef COMMON_V6
typedef struct { HWND hwnd; DWORD msg; ULONG_PTR wp; LONG_PTR lp; DWORD time; int x, y; DWORD priv; } MSG;
__declspec(dllimport) BOOL MoveWindow(HWND, int, int, int, int, BOOL);
__declspec(dllimport) BOOL ShowWindow(HWND, int);
__declspec(dllimport) BOOL IsWindowVisible(HWND);
__declspec(dllimport) HWND SetActiveWindow(HWND);
__declspec(dllimport) HWND GetForegroundWindow(void);
__declspec(dllimport) BOOL ClientToScreen(HWND, int*);
__declspec(dllimport) BOOL SetCursorPos(int, int);
__declspec(dllimport) BOOL PostMessageW(HWND, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL PeekMessageW(MSG*, HWND, DWORD, DWORD, DWORD);
__declspec(dllimport) LONG_PTR DispatchMessageW(const MSG*);
__declspec(dllimport) DWORD GetTickCount(void);

static void hover(HWND hwnd, int x, int y) {
    int pt[] = {x, y};
    CHECK(ClientToScreen(hwnd, pt) && SetCursorPos(pt[0], pt[1]));
    CHECK(PostMessageW(hwnd, 0x200, 0, x | (y << 16))); // WM_MOUSEMOVE
    MSG move;
    CHECK(PeekMessageW(&move, hwnd, 0x200, 0x200, 1));
    DispatchMessageW(&move); // GetCursorPos must still match this move.
}

static void button_leave(HWND parent) {
    enum { BM_GETSTATE = 0xf2, BST_HOT = 0x200, WM_MOUSELEAVE = 0x2a3 };
    HWND a = control(parent, L"Button", 0, 1), b = control(parent, L"Button", 0, 2);
    CHECK(MoveWindow(a, 5, 5, 90, 30, 0) && MoveWindow(b, 105, 5, 90, 30, 0));
    ShowWindow(a, 5);
    ShowWindow(b, 5);
    MSG msg;
    for (int pass = 0; pass < 2; ++pass) {
        hover(a, 10, 10);
        hover(a, 15, 10);
        CHECK(SendMessageW(a, BM_GETSTATE, 0, 0) & BST_HOT);
        CHECK(!PeekMessageW(&msg, a, WM_MOUSELEAVE, WM_MOUSELEAVE, 1));
        hover(b, 10, 10);
        CHECK(PeekMessageW(&msg, a, WM_MOUSELEAVE, WM_MOUSELEAVE, 1) && !msg.wp && !msg.lp);
        DispatchMessageW(&msg);
        CHECK(!(SendMessageW(a, BM_GETSTATE, 0, 0) & BST_HOT));
        CHECK(SendMessageW(b, BM_GETSTATE, 0, 0) & BST_HOT);
        hover(parent, 2, 140);
        CHECK(PeekMessageW(&msg, b, WM_MOUSELEAVE, WM_MOUSELEAVE, 1));
        DispatchMessageW(&msg);
        CHECK(!(SendMessageW(b, BM_GETSTATE, 0, 0) & BST_HOT));
    }
    CHECK(DestroyWindow(a) && DestroyWindow(b));
}

static void wait_tip(HWND tip, BOOL visible) {
    DWORD start = GetTickCount(), since = start;
    BOOL seen = 0;
    for (;;) {
        MSG msg;
        if (PeekMessageW(&msg, 0, 0, 0, 1)) DispatchMessageW(&msg);
        else Sleep(5);
        DWORD now = GetTickCount();
        CHECK(now - start < 3000);
        if (!!IsWindowVisible(tip) != visible) {
            CHECK(!seen); // A brief flash followed by a hide is not a pass.
            continue;
        }
        if (!visible) return;
        if (!seen) since = now;
        seen = 1;
        if (now - since >= 350) return; // span multiple COMCTL32 hover rechecks
    }
}

static void overflow_tips(HWND parent) {
    CHECK(MoveWindow(parent, 80, 70, 360, 160, 0));
    ShowWindow(parent, 5);
    SetActiveWindow(parent);
    CHECK(GetForegroundWindow() == parent);
    if (themed) button_leave(parent);
    WORD label[] = L"Long label clipped by both the tree and the list column";
    HWND tree = control(parent, L"SysTreeView32", 0, 1);
    HWND list = control(parent, L"SysListView32", 1, 2); // LVS_REPORT
    SendMessageW(list, 0x1036, 0x4000, 0x4000); // LVM_SETEXTENDEDLISTVIEWSTYLE: LVS_EX_LABELTIP
    CHECK(MoveWindow(tree, 5, 5, 125, 120, 0) && MoveWindow(list, 150, 5, 180, 120, 0));
    ShowWindow(tree, 5);
    ShowWindow(list, 5);
    struct { HANDLE parent, after; TVITEMW node; } insert = {.node = {.mask = 1, .text = label}};
    union { HANDLE item; int rect[4]; } tv;
    tv.item = (HANDLE)SendMessageW(tree, 0x1132, 0, (LONG_PTR)&insert);
    CHECK(tv.item && SendMessageW(tree, 0x1104, 1, (LONG_PTR)&tv)); // TVM_GETITEMRECT
    LVCOLUMNW col = {.mask = 6, .width = 95, .text = L"Name"};
    LVITEMW row = {.mask = 1, .text = label};
    CHECK(!SendMessageW(list, 0x1061, 0, (LONG_PTR)&col));
    CHECK(!SendMessageW(list, 0x104d, 0, (LONG_PTR)&row));
    int lv[4] = {2}; // LVIR_LABEL
    CHECK(SendMessageW(list, 0x100e, 0, (LONG_PTR)lv)); // LVM_GETITEMRECT
    HWND tree_tip = (HWND)SendMessageW(tree, 0x1119, 0, 0); // TVM_GETTOOLTIPS
    HWND list_tip = (HWND)SendMessageW(list, 0x104e, 0, 0); // LVM_GETTOOLTIPS
    CHECK(tree_tip && list_tip && !IsWindowVisible(tree_tip) && !IsWindowVisible(list_tip));
    for (int pass = 0; pass < 2; ++pass) {
        // Enter through the empty part of the tree. Its first move relays
        // the tool to COMCTL32; a change of label then requests an update.
        hover(tree, 10, 100);
        hover(tree, 10, 95);
        hover(tree, tv.rect[0] + 8, (tv.rect[1] + tv.rect[3]) / 2);
        wait_tip(tree_tip, 1);
        hover(parent, 2, 140);
        wait_tip(tree_tip, 0);
        hover(list, lv[0] + 25, (lv[1] + lv[3]) / 2);
        wait_tip(list_tip, 1);
        hover(parent, 2, 140);
        wait_tip(list_tip, 0);
    }
    CHECK(GetForegroundWindow() == parent);
    CHECK(DestroyWindow(tree) && DestroyWindow(list));
}

__declspec(dllimport) HANDLE GetWindowDC(HWND);
__declspec(dllimport) int ReleaseDC(HWND, HANDLE);
__declspec(dllimport) DWORD GetPixel(HANDLE, int, int);
__declspec(dllimport) DWORD SetPixel(HANDLE, int, int, DWORD);
__declspec(dllimport) HWND SetFocus(HWND);
__declspec(dllimport) BOOL EnableWindow(HWND, BOOL);
__declspec(dllimport) BOOL SetProcessDpiAwarenessContext(HANDLE);
__declspec(dllimport) unsigned GetDpiForWindow(HWND);
__declspec(dllimport) BOOL GetClientRect(HWND, int*);
__declspec(dllimport) BOOL GetCaretPos(int*);
__declspec(dllimport) HANDLE CreateFontW(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD,
                                       DWORD, DWORD, DWORD, DWORD, const WORD*);
__declspec(dllimport) HANDLE SelectObject(HANDLE, HANDLE);
__declspec(dllimport) BOOL GetTextExtentPoint32W(HANDLE, const WORD*, int, int*);
__declspec(dllimport) HWND CreateDialogIndirectParamW(HANDLE, const WORD*, HWND, WNDPROC, LONG_PTR);
__declspec(dllimport) long EnableThemeDialogTexture(HWND, DWORD);
__declspec(dllimport) HANDLE GetDC(HWND);
__declspec(dllimport) BOOL InvalidateRect(HWND, const int*, BOOL);

static LONG_PTR __stdcall page_proc(HWND hwnd, unsigned message, ULONG_PTR wp, LONG_PTR lp) {
    if (message == 0x110) {
        // A property page initializes its buffered controls before COMCTL32
        // enables the tab texture and shows the page.
        HWND slider = CreateWindowExW(0, L"msctls_trackbar32", L"", 0x50000010,
                                     4, 36, 72, 32, hwnd, (HANDLE)3, instance, 0);
        CHECK(slider);
        SendMessageW(slider, 0x405, 1, 70); // TBM_SETPOS with redraw
        CHECK(EnableThemeDialogTexture(hwnd, 6) == 0); // ETDT_ENABLETAB
    }
    return 0;
}

static void themed_page(void) {
    HWND parent = CreateWindowExW(0, L"CommonParent", L"", WS_POPUP | 0x10000000, 0, 0,
                                  160, 100, 0, 0, instance, 0);
    CHECK(parent);
    static const __declspec(align(4)) WORD page[] = {
        0x400, 0x4000, 0, 0, 0, 0, 0, 60, 50, 0, 0, 0
    };
    HWND dlg = CreateDialogIndirectParamW(instance, page, parent, page_proc, 0);
    CHECK(dlg);
    HWND label = CreateWindowExW(0, L"Static", L"R", 0x50000000, 0, 6, 52, 18, dlg, 0, instance, 0);
    HWND edit = CreateWindowExW(0x200, L"Edit", L"", 0x50000080, 24, 2, 48, 26, dlg, 0, instance, 0);
    HANDLE font = CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Segoe UI");
    CHECK(label && edit && font);
    SendMessageW(edit, 0x30, (ULONG_PTR)font, 0);
    CHECK(SendMessageW(edit, 0xc, 0, (LONG_PTR)L"12"));
    ShowWindow(dlg, 5);
    CHECK(InvalidateRect(dlg, 0, 1));
    MSG msg;
    for (int i = 0; PeekMessageW(&msg, dlg, 15, 15, 1); ++i) {
        CHECK(i < 32);
        DispatchMessageW(&msg);
    }
    HANDLE dc = GetDC(dlg);
    DWORD body = GetPixel(dc, 4, 32);
    CHECK(body != 0xffffffff && body != GetSysColor(15) && GetPixel(dc, 18, 14) == body);
    CHECK(GetPixel(dc, 40, 64) == body); // below the channel, inside the trackbar
    CHECK(GetPixel(dc, 40, 46) != body); // the channel still painted
    // The label overlaps both the edit's left edge and its first digit.
    CHECK(GetPixel(dc, 24, 12) != body);
    unsigned ink = 0;
    for (int y = 6; y < 22; ++y)
        for (int x = 27; x < 47; ++x)
            ink += GetPixel(dc, x, y) < 0x808080;
    CHECK(ink);
    CHECK(ReleaseDC(dlg, dc) && DestroyWindow(parent) && DeleteObject(font));
}

enum { EM_GETRECT = 0xb2, EM_SETSEL = 0xb1, EM_SETMARGINS = 0xd3, EM_GETMARGINS = 0xd4,
       EM_POSFROMCHAR = 0xd6, EM_CHARFROMPOS = 0xd7 };

static void edit_layout(HWND edit, int left, int right, int advance) {
    int client[4], rect[4], caret[2];
    CHECK(SendMessageW(edit, EM_GETMARGINS, 0, 0) == (left | (right << 16)));
    CHECK(GetClientRect(edit, client));
    SendMessageW(edit, EM_GETRECT, 0, (LONG_PTR)rect);
    CHECK(rect[0] == left && rect[2] == client[2] - right && rect[1] == 0);
    CHECK(SendMessageW(edit, EM_POSFROMCHAR, 0, 0) == left);
    CHECK(SendMessageW(edit, EM_POSFROMCHAR, 1, 0) == left + advance);
    CHECK(SendMessageW(edit, EM_CHARFROMPOS, 0, left + advance) == 1);
    // EM_SETSEL alone need not scroll the new selection into view.
    SendMessageW(edit, EM_SETSEL, 1, 1);
    SendMessageW(edit, 0xb7, 0, 0); // EM_SCROLLCARET
    CHECK(GetCaretPos(caret) && caret[0] == left + advance && caret[1] == rect[1]);
    SendMessageW(edit, EM_SETSEL, 0, 0);
    SendMessageW(edit, 0xb7, 0, 0);
    CHECK(GetCaretPos(caret) && caret[0] == left && caret[1] == rect[1]);
}

static void edit_font_margins(HWND parent) {
    // Multiline EDIT only positions its caret when all ancestors are visible.
    CHECK(MoveWindow(parent, 0, 0, 180, 80, 0));
    ShowWindow(parent, 5);
    HWND edit = CreateWindowExW(0, L"Edit", L"WW", WS_CHILD | 0x10000084, 0, 0, 160, 60,
                                parent, 0, instance, 0);
    CHECK(edit);
    HANDLE previous = 0;
    for (int i = 0; i < 2; ++i) {
        HANDLE font = CreateFontW(i ? -32 : -12, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0,
                                  i ? L"微软雅黑" : L"Segoe UI");
        CHECK(font);
        SetFocus(parent);
        SendMessageW(edit, 0x30, (ULONG_PTR)font, 1); // WM_SETFONT
        SetFocus(edit);
        if (previous) CHECK(DeleteObject(previous));
        previous = font;
        HANDLE dc = GetWindowDC(edit);
        HANDLE old = SelectObject(dc, font);
        int alphabet[2], size[2];
        CHECK(old && GetTextExtentPoint32W(dc, L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 52, alphabet));
        CHECK(GetTextExtentPoint32W(dc, L"W", 1, size));
        CHECK(SelectObject(dc, old) == font && ReleaseDC(edit, dc));
        // At 32px YaHei has a smaller left overhang (5px vs 30px right).
        int margin = ((alphabet[0] / 26 + 1) / 2) / 2;
        int left = i ? 5 : margin;
        CHECK(margin > 0 && (!i || margin > left));
        edit_layout(edit, left, margin, size[0]);
        SendMessageW(edit, EM_SETMARGINS, 3, 0x00090002);
        edit_layout(edit, 2, 9, size[0]);
        SendMessageW(edit, EM_SETMARGINS, 1, 0);
        edit_layout(edit, 0, 9, size[0]);
        SendMessageW(edit, EM_SETMARGINS, 2, 0xffff0000u);
        edit_layout(edit, 0, margin, size[0]);
        SendMessageW(edit, EM_SETMARGINS, 1, 0xffff);
        edit_layout(edit, left, margin, size[0]);
    }
    SetFocus(parent);
    CHECK(DestroyWindow(edit) && DeleteObject(previous));
}

static DWORD edit_edge(HWND edit) {
    HANDLE dc = GetWindowDC(edit);
    CHECK(dc && SetPixel(dc, 32, 12, 0x135724) == 0x135724);
    SendMessageW(edit, 0x85, 1, 0);
    CHECK(GetPixel(dc, 32, 12) == 0x135724);
    DWORD bottom = GetPixel(dc, 32, 23);
    CHECK(bottom != 0xffffffff && ReleaseDC(edit, dc));
    return bottom;
}

static void edit_borders(HWND parent) {
    HWND edit = CreateWindowExW(0x200, L"Edit", L"", WS_CHILD | 0x10000080, 4, 2, 64, 24, parent, 0, instance, 0);
    HWND ro = CreateWindowExW(0x200, L"Edit", L"Name", WS_CHILD | 0x10000880, 4, 30, 64, 24, parent, 0, instance, 0);
    CHECK(edit && ro && GetWindowTheme(edit) && GetWindowTheme(ro));
    int rect[4];
    CHECK(GetClientRect(edit, rect) && rect[2] == 60 && rect[3] == 20);
    DWORD normal = edit_edge(edit);
    CHECK(edit_edge(ro) == normal);
    SetFocus(edit);
    DWORD focused = edit_edge(edit);
    CHECK(focused != normal);
    SetFocus(parent);
    CHECK(edit_edge(edit) == normal);
    SendMessageW(edit, 0x200, 0, 0x50005);
    edit_edge(edit);
    SendMessageW(edit, 0x2a3, 0, 0);
    CHECK(edit_edge(edit) == normal);
    EnableWindow(edit, 0);
    CHECK(edit_edge(edit) != focused);
    EnableWindow(edit, 1);
    CHECK(SetWindowTheme(edit, L"", L"") == 0 && edit_edge(edit) == GetSysColor(20));
    CHECK(SetWindowTheme(edit, 0, 0) == 0 && edit_edge(edit) == normal);
    CHECK(DestroyWindow(edit) && DestroyWindow(ro));
}
#endif

void mainCRTStartup(void) {
    const char* args = GetCommandLineA();
    unsigned length = test_strlen(args);
#ifdef COMMON_V6
    BOOL edit_only = length >= 7 && !lstrcmpA(args + length - 7, " --edit");
    if (edit_only) CHECK(SetProcessDpiAwarenessContext((HANDLE)-4)); // PMv2
#endif
    initialize_controls();
    register_class(L"CommonParent", parent_proc);
    HWND parent = create_window(L"CommonParent", L"", 0);
#ifdef COMMON_V6
    if (edit_only) {
        unsigned dpi = GetDpiForWindow(parent);
        CHECK(IsThemeActive());
        edit_borders(parent);
        edit_font_margins(parent);
        CHECK(DestroyWindow(parent) && UnregisterClassW(L"CommonParent", instance));
        CHECK(dpi == 96 || dpi == 144 || dpi == 192);
        test_out(dpi == 96 ? "Edit 96 DPI ok\n" : dpi == 144 ? "Edit 144 DPI ok\n" : "Edit 192 DPI ok\n");
        ExitProcess(0);
    }
#endif
    themed = length >= 7 && !lstrcmpA(args + length - 7, " --aero");
    if (themed) {
        CHECK(IsThemeActive());
#ifdef COMMON_V6
        edit_borders(parent);
        themed_page();
#endif
        HWND button = control(parent, L"Button", 0, 3);
        CHECK(GetWindowTheme(button));
        CHECK(SetWindowTheme(button, L"", L"") == 0 && !GetWindowTheme(button));
        CHECK(SetWindowTheme(button, 0, 0) == 0 && GetWindowTheme(button));
        CHECK(DestroyWindow(button));
        HWND scroll = control(parent, L"ScrollBar", 1, 4);
        CHECK(GetWindowTheme(scroll));
        SendMessageW(scroll, 0xe2, 0, 200); // SBM_SETRANGE
        SendMessageW(scroll, 0xe0, 75, 1); // SBM_SETPOS
        CHECK(SendMessageW(scroll, 0xe1, 0, 0) == 75);
        CHECK(DestroyWindow(scroll));
        HWND listbox = control(parent, L"ListBox", 0x200000, 5);
        CHECK(SendMessageW(listbox, 0x180, 0, (LONG_PTR)L"Aero") == 0);
        CHECK(SendMessageW(listbox, 0x186, 0, 0) == 0);
        CHECK(SendMessageW(listbox, 0x188, 0, 0) == 0);
        CHECK(DestroyWindow(listbox));
    } else {
        CHECK(!IsThemeActive());
        CHECK(!OpenThemeData(parent, L"ListView") && !GetWindowTheme(parent));
        CHECK(GetThemeSysColor(0, 5) == GetSysColor(5)); // COLOR_WINDOW
        CHECK(GetThemeSysColor(0, 8) == GetSysColor(8)); // COLOR_WINDOWTEXT
    }
    HANDLE images = make_images();
    test_tree(parent, images);
    test_list(parent, images);
    CHECK(ImageList_Remove(images, 0) && ImageList_GetImageCount(images) == 1);
    CHECK(ImageList_Destroy(images));
    int error = extra_controls(parent);
    if (error) test_fail("extra controls\n", error);
#ifdef COMMON_V6
    overflow_tips(parent);
#endif
    CHECK(DestroyWindow(parent));
    CHECK(UnregisterClassW(L"CommonParent", instance));
    test_out("user_common ok\n");
    ExitProcess(0);
}
