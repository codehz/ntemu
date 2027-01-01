#include "win.h"

__declspec(dllimport) HANDLE __stdcall LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall RegisterEventSourceW(const WORD*, const WORD*);
__declspec(dllimport) BOOL __stdcall ReportEventW(HANDLE, WORD, WORD, DWORD, void*, WORD, DWORD, const WORD**, void*);
__declspec(dllimport) BOOL __stdcall DeregisterEventSource(HANDLE);

typedef DWORD (__stdcall *Callback)(DWORD, void*, HANDLE);
static HANDLE (__stdcall *EvtSubscribe)(HANDLE, HANDLE, const WORD*, const WORD*, HANDLE, void*, Callback, DWORD);
static BOOL (__stdcall *EvtNext)(HANDLE, DWORD, HANDLE*, DWORD, DWORD, DWORD*);
static BOOL (__stdcall *EvtRender)(HANDLE, HANDLE, DWORD, DWORD, void*, DWORD*, DWORD*);
static BOOL (__stdcall *EvtClose)(HANDLE);
enum { FutureEvents = 1, ActionDeliver = 1, RenderXml = 1 };

static void fail(const char* operation, DWORD error, DWORD line) {
    char text[] = ": 0x00000000\n";
    for (unsigned i = 0; i < 8; ++i) text[11-i] = "0123456789abcdef"[(error >> (4*i)) & 15];
    test_out(operation);
    test_fail(text, line);
}
#define CHECK(x) do { if (!(x)) fail(#x, GetLastError(), __LINE__); } while (0)

static HANDLE delivered;
static DWORD callbacks;
static const WORD* const live[] = {L"ntemu-live-first", L"ntemu-live-second"};
static WORD pushed[4096], pulled[4096];

static void render(HANDLE event, WORD* xml, DWORD bytes, const WORD* marker) {
    DWORD used, count;
    CHECK(EvtRender(0, event, RenderXml, bytes, xml, &used, &count));
    CHECK(used <= bytes && !(used & 1));
    for (DWORD i = 0; i < used / 2; ++i) {
        DWORD j = 0;
        while (marker[j] && i + j < used / 2 && xml[i+j] == marker[j]) ++j;
        if (!marker[j]) return;
    }
    test_fail("unexpected subscription record\n", __LINE__);
}

static DWORD __stdcall callback(DWORD action, void* context, HANDLE event) {
    if (action != ActionDeliver) fail("subscription error", (DWORD)(ULONG_PTR)event, __LINE__);
    CHECK(context == delivered);
    // The callback borrows the event only for the duration of this call.
    DWORD index = __atomic_fetch_add(&callbacks, 1, __ATOMIC_RELAXED);
    CHECK(index < 2);
    render(event, pushed, sizeof(pushed), live[index]);
    CHECK(SetEvent(delivered));
    return 0;
}

static void publish(HANDLE source, DWORD id, const WORD* text) {
    CHECK(ReportEventW(source, 4, 0, id, 0, 1, 0, &text, 0));
}

// An empty read arms the asynchronous notification. Do this before the
// first wait as well as after draining each delivery.
static void arm(HANDLE sub, HANDLE signal) {
    HANDLE event;
    DWORD count;
    CHECK(!EvtNext(sub, 1, &event, 0, 0, &count) && GetLastError() == 259); // ERROR_NO_MORE_ITEMS
    CHECK(ResetEvent(signal));
}

static void pull(HANDLE sub, HANDLE signal, const WORD* marker) {
    DWORD result = WaitForSingleObject(signal, 4000);
    if (result != WAIT_OBJECT_0) fail("pull wait", result, __LINE__);
    HANDLE event;
    DWORD count;
    CHECK(EvtNext(sub, 1, &event, 0, 0, &count));
    CHECK(count == 1);
    render(event, pulled, sizeof(pulled), marker);
    CHECK(EvtClose(event));
    arm(sub, signal);
}

void mainCRTStartup(void) {
    HANDLE dll = LoadLibraryW(L"wevtapi.dll");
    CHECK(dll);
#define LOAD(fn) CHECK((fn = GetProcAddress(dll, #fn)) != 0)
    LOAD(EvtSubscribe);
    LOAD(EvtNext);
    LOAD(EvtRender);
    LOAD(EvtClose);
    HANDLE source = RegisterEventSourceW(0, L"NtemuSubscription");
    CHECK(source);
    publish(source, 418, L"ntemu-history");
    delivered = CreateEventA(0, 0, 0, 0);
    HANDLE signal = CreateEventA(0, 1, 0, 0);
    CHECK(signal && delivered);
    const WORD* query = L"*[System[Provider[@Name='NtemuSubscription'] and EventID=418]]";
    HANDLE poll = EvtSubscribe(0, signal, L"Application", query, 0, 0, 0, FutureEvents);
    CHECK(poll);
    arm(poll, signal);
    HANDLE push = EvtSubscribe(0, 0, L"Application", query, 0, delivered, callback, FutureEvents);
    CHECK(push);
    publish(source, 419, L"ntemu-excluded");
    for (DWORD i = 0; i < 2; ++i) {
        publish(source, 418, live[i]);
        pull(poll, signal, live[i]);
        DWORD result = WaitForSingleObject(delivered, 4000);
        if (result != WAIT_OBJECT_0) fail("callback wait", result, __LINE__);
    }
    CHECK(EvtClose(push));
    // The second subscription must remain live after the first is closed.
    publish(source, 418, L"ntemu-after-close");
    pull(poll, signal, L"ntemu-after-close");
    CHECK(__atomic_load_n(&callbacks, __ATOMIC_RELAXED) == 2);
    CHECK(EvtClose(poll));
    CHECK(DeregisterEventSource(source));
    CHECK(CloseHandle(signal) && CloseHandle(delivered));
    test_out("event subscription ok\n");
    ExitProcess(0);
}
