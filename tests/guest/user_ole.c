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
static DWORD over(void* self, DWORD keys, LONG_PTR point, DWORD* effect) {
    *effect = 0;
    return 0;
}
static DWORD enter(void* self, void* data, DWORD keys, LONG_PTR point, DWORD* effect) {
    return over(self, keys, point, effect);
}
static DWORD leave(void* self) { return 0; }
static void* methods[] = {query, retain, release, enter, over, leave, enter};
static void** target = methods;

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
        CHECK(!RevokeDragDrop(hwnd));
        CHECK(RevokeDragDrop(hwnd) == 0x80040100);
        CHECK(refs == 1);
    }
    CHECK(DestroyWindow(hwnd));
    OleUninitialize();
    test_out("user_ole ok\n");
    ExitProcess(0);
}
