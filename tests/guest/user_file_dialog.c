#include "user_window.h"

typedef struct {
    DWORD size;
    HANDLE owner, instance;
    const WORD *filter;
    WORD *custom;
    DWORD custom_size, index;
    WORD *file;
    DWORD capacity;
    WORD *title;
    DWORD title_size;
    const WORD *directory, *caption;
    DWORD flags;
    WORD offset, extension;
    const WORD *default_extension;
    LONG_PTR data;
    WNDPROC hook;
    const WORD *template_name;
    void *reserved;
    DWORD reserved_size, flags_ex;
} OpenFileName;
_Static_assert(sizeof(OpenFileName) == 152, "OPENFILENAMEW");
__declspec(dllimport) BOOL GetOpenFileNameW(OpenFileName*);
__declspec(dllimport) BOOL GetSaveFileNameW(OpenFileName*);
__declspec(dllimport) DWORD CommDlgExtendedError(void);
__declspec(dllimport) BOOL PostMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) HANDLE GetParent(HANDLE);
__declspec(dllimport) BOOL IsWindowEnabled(HANDLE);
__declspec(dllimport) BOOL InitCommonControlsEx(const DWORD*);
__declspec(dllimport) HANDLE FindWindowExW(HANDLE, HANDLE, const WORD*, const WORD*);
__declspec(dllimport) LONG_PTR SendMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) BOOL ImageList_GetIconSize(HANDLE, int*, int*);
__declspec(dllimport) int ImageList_GetImageCount(HANDLE);
__declspec(dllimport) DWORD GetDpiForWindow(HANDLE);
__declspec(dllimport) BOOL SetProcessDPIAware(void);
__declspec(dllimport) LONG_PTR GetWindowLongPtrW(HANDLE, int);
__declspec(dllimport) LONG_PTR CallWindowProcW(WNDPROC, HANDLE, DWORD, ULONG_PTR, LONG_PTR);
__declspec(dllimport) int wsprintfA(char*, const char*, ...);

static HANDLE owner, dialog;
static int stock_width, stock_height;

// Ask COMCTL32 directly for the small View strip, bypassing SendMessage's
// dispatch path. Do not impose a DPI scaling policy on the classic picker.
static void measure_stock_strip(void) {
    HANDLE bar = create_window(L"ToolbarWindow32", L"", owner);
    WNDPROC proc = (WNDPROC)GetWindowLongPtrW(bar, -4); // GWLP_WNDPROC
    struct { HANDLE instance; ULONG_PTR id; } bitmap = {(HANDLE)-1, 4}; // IDB_VIEW_SMALL_COLOR
    CHECK(proc && CallWindowProcW(proc, bar, 0x413, 0, (LONG_PTR)&bitmap) >= 0); // TB_ADDBITMAP
    HANDLE images = (HANDLE)SendMessageW(bar, 0x431, 0, 0);
    CHECK(images && ImageList_GetIconSize(images, &stock_width, &stock_height));
    CHECK(stock_width > 0 && stock_height > 0 && DestroyWindow(bar));
}

static LONG_PTR __stdcall cancel(HANDLE child, unsigned msg, ULONG_PTR wp, LONG_PTR lp) {
    (void)wp;
    if (msg == 0x4e && ((DWORD*)lp)[4] == (DWORD)-601) { // WM_NOTIFY, CDN_INITDONE
        dialog = GetParent(child);
        CHECK(dialog && !IsWindowEnabled(owner));
        HANDLE bar = FindWindowExW(dialog, 0, L"ToolbarWindow32", 0);
        CHECK(bar);
        HANDLE images = (HANDLE)SendMessageW(bar, 0x431, 0, 0); // TB_GETIMAGELIST
        int width, height;
        CHECK(GetDpiForWindow(bar) == GetDpiForWindow(owner));
        CHECK(images && ImageList_GetIconSize(images, &width, &height));
        CHECK(width == stock_width && height == stock_height && ImageList_GetImageCount(images) >= 17);
        CHECK(PostMessageW(dialog, 0x111, 2, 0)); // WM_COMMAND, IDCANCEL
    }
    return 0;
}

void mainCRTStartup(void) {
    static WORD path[260];
    CHECK(SetProcessDPIAware());
    const DWORD controls[2] = {sizeof(controls), 0x42ff}; // Win95, UserEx and standard classes
    CHECK(InitCommonControlsEx(controls));
    owner = create_window(L"Static", L"Owner", 0);
    CHECK(owner && IsWindowEnabled(owner));
    measure_stock_strip();
    for (unsigned save = 0; save < 2; ++save) {
        dialog = 0;
        OpenFileName ofn = {.size = sizeof(ofn), .owner = owner, .file = path, .capacity = 260,
                            .directory = L"C:\\Users\\user\\Documents", .flags = 0x80028, .hook = cancel};
        BOOL result = save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
        CHECK(!result && !CommDlgExtendedError());
        CHECK(dialog && !IsWindow(dialog) && IsWindowEnabled(owner));
    }
    char result[64];
    wsprintfA(result, "user_file_dialog ok (%u DPI)\n", GetDpiForWindow(owner));
    CHECK(DestroyWindow(owner));
    test_out(result);
    ExitProcess(0);
}
