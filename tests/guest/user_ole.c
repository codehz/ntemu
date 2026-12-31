// A partial RegisterDragDrop can leave OleDropTargetInterface behind even
// though the native window broker never published a marshaled interface.
#include "user_window.h"

__declspec(dllimport) int OleInitialize(void*);
__declspec(dllimport) void OleUninitialize(void);
__declspec(dllimport) DWORD RegisterDragDrop(HANDLE, void*);
__declspec(dllimport) DWORD RevokeDragDrop(HANDLE);
__declspec(dllimport) LONG_PTR DefWindowProcW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) HANDLE SetCapture(HANDLE);
__declspec(dllimport) HANDLE GetCapture(void);
__declspec(dllimport) BOOL ReleaseCapture(void);
__declspec(dllimport) BOOL ShowWindow(HANDLE, int);
__declspec(dllimport) BOOL SetCursorPos(int, int);
__declspec(dllimport) HANDLE WindowFromPoint(LONG_PTR);
__declspec(dllimport) BOOL PostMessageW(HANDLE, unsigned, ULONG_PTR, LONG_PTR);
__declspec(dllimport) DWORD DoDragDrop(void*, void*, DWORD, DWORD*);
__declspec(dllimport) DWORD SHCreateDataObject(void*, DWORD, void*, void*, const DWORD*, void*);
__declspec(dllimport) DWORD OleSetClipboard(void*);
__declspec(dllimport) DWORD OleIsCurrentClipboard(void*);

static unsigned refs = 1;
static unsigned retain(void* self) { return ++refs; }
static unsigned release(void* self) { return --refs; }
static DWORD query(void* self, const DWORD* iid, void** out) {
    *out = 0;
    if ((iid[0] && iid[0] != 0x122) || iid[1] || iid[2] != 0xc0 || iid[3] != 0x46000000)
        return 0x80004002;
    retain(self);
    *out = self;
    return 0;
}
static unsigned entered, dropped, left, polls;
static DWORD accepted;
static BOOL cancel;
static DWORD over(void* self, DWORD keys, LONG_PTR point, DWORD* effect) {
    *effect &= accepted;
    return 0;
}
static DWORD enter(void* self, void* data, DWORD keys, LONG_PTR point, DWORD* effect) {
    CHECK(data);
    ++entered;
    return over(self, keys, point, effect);
}
static DWORD leave(void* self) { ++left; return 0; }
static DWORD drop(void* self, void* data, DWORD keys, LONG_PTR point, DWORD* effect) {
    CHECK(data && (*effect & 1));
    ++dropped;
    return over(self, keys, point, effect);
}
static void* methods[] = {query, retain, release, enter, over, leave, drop};
static void** target = methods;

static DWORD source_query(void* self, const DWORD* iid, void** out) {
    if ((!iid[0] || iid[0] == 0x121) && !iid[1] && iid[2] == 0xc0 && iid[3] == 0x46000000) {
        *out = self;
        retain(self);
        return 0;
    }
    *out = 0;
    return 0x80004002;
}
static DWORD proceed(void* self, BOOL escape, DWORD keys) {
    if (polls++) return cancel ? 0x40101 : 0x40100;
    HANDLE capture = GetCapture();
    CHECK(capture && PostMessageW(capture, 0x202, 0, 0)); // WM_LBUTTONUP
    return 0;
}
static DWORD feedback(void* self, DWORD effect) { return 0x40102; }
static void* source_methods[] = {source_query, retain, release, proceed, feedback};
static void** source = source_methods;

static void exercise_drag(HANDLE hwnd) {
    static const DWORD iid[] = {0x10e, 0, 0xc0, 0x46000000};
    void*** data = 0;
    CHECK(!SHCreateDataObject(0, 0, 0, 0, iid, &data) && data);
    ShowWindow(hwnd, 5);
    CHECK(SetCursorPos(20, 20) && WindowFromPoint(0x1400000014LL) == hwnd);
    for (int i = 0; i < 3; ++i) {
        accepted = i != 1;
        cancel = i == 2;
        entered = dropped = left = polls = 0;
        DWORD effect = 0;
        // OLE waits for the first pointer message before polling the source.
        CHECK(PostMessageW(hwnd, 0x200, 1, 0x140014));
        DWORD hr = DoDragDrop(data, &source, 3, &effect);
        CHECK(hr == (cancel ? 0x40101u : 0x40100u));
        CHECK(entered == 1 && !GetCapture());
        CHECK(dropped == (i == 0) && left == (i != 0));
        CHECK(effect == (i == 0));
    }
    ((DWORD (*)(void*))(*data)[2])(data);
}

static void replace_clipboard(void) {
    static const DWORD iid[] = {0x10e, 0, 0xc0, 0x46000000};
    void ***first = 0, ***second = 0;
    CHECK(!SHCreateDataObject(0, 0, 0, 0, iid, &first));
    CHECK(!SHCreateDataObject(0, 0, 0, 0, iid, &second));
    // Exhaust the initial exporter batch as well as replacing an existing owner.
    for (unsigned i = 0; i < 24; ++i) {
        void* current = i & 1 ? second : first;
        CHECK(!OleSetClipboard(current) && !OleIsCurrentClipboard(current));
        CHECK(OleIsCurrentClipboard(i & 1 ? first : second) == 1);
    }
    CHECK(!OleSetClipboard(0));
    ((DWORD (*)(void*))(*first)[2])(first);
    ((DWORD (*)(void*))(*second)[2])(second);
}

void mainCRTStartup(void) {
    CHECK(!OleInitialize(0));
    register_class(L"OleFixture", DefWindowProcW);
    HANDLE hwnd = create_window(L"OleFixture", L"Drop", 0);
    // OLE transfers capture to a message-only helper while pumping mouse input.
    HANDLE helper = create_window(L"OleFixture", L"Capture", HWND_MESSAGE);
    SetCapture(hwnd);
    CHECK(SetCapture(helper) == hwnd && GetCapture() == helper);
    CHECK(ReleaseCapture() && !GetCapture());
    SetCapture(helper);
    CHECK(DestroyWindow(helper) && !GetCapture());
    for (int i = 0; i < 2; ++i) {
        CHECK(!RegisterDragDrop(hwnd, &target));
        CHECK(refs > 1);
        CHECK(RegisterDragDrop(hwnd, &target) == 0x80040101);
        if (!i) exercise_drag(hwnd);
        CHECK(!RevokeDragDrop(hwnd));
        CHECK(RevokeDragDrop(hwnd) == 0x80040100);
        CHECK(refs == 1);
    }
    CHECK(DestroyWindow(hwnd));
    replace_clipboard();
    OleUninitialize();
    test_out("user_ole ok\n");
    ExitProcess(0);
}
