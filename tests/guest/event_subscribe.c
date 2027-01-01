#include "win.h"

__declspec(dllimport) HANDLE __stdcall LoadLibraryW(const WORD*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall RegisterEventSourceW(const WORD*, const WORD*);
__declspec(dllimport) BOOL __stdcall ReportEventW(HANDLE, WORD, WORD, DWORD, void*, WORD, DWORD, const WORD**, void*);
__declspec(dllimport) BOOL __stdcall DeregisterEventSource(HANDLE);

typedef DWORD (__stdcall *Callback)(DWORD, void*, HANDLE);
static HANDLE (__stdcall *EvtSubscribe)(HANDLE, HANDLE, const WORD*, const WORD*, HANDLE, void*, Callback, DWORD);
static HANDLE (__stdcall *EvtCreateBookmark)(const WORD*);
static BOOL (__stdcall *EvtUpdateBookmark)(HANDLE, HANDLE);
static BOOL (__stdcall *EvtNext)(HANDLE, DWORD, HANDLE*, DWORD, DWORD, DWORD*);
static BOOL (__stdcall *EvtRender)(HANDLE, HANDLE, DWORD, DWORD, void*, DWORD*, DWORD*);
static BOOL (__stdcall *EvtClose)(HANDLE);
enum { FutureEvents = 1, StartAfterBookmark = 3, Strict = 0x10000, ActionDeliver = 1, RenderXml = 1, RenderBookmark = 2 };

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
static const WORD* const resumed[] = {L"ntemu-gap-first", L"ntemu-gap-second", L"ntemu-resumed-live"};
static const WORD* const* expected;
static DWORD expected_count;
static const char bookmark_path[] = "C:\\Temp\\subscription.xml";
static WORD pushed[4096], pulled[4096];

static HANDLE load_bookmark(void) {
    HANDLE file = CreateFileA(bookmark_path, 0x80000000, 0, 0, 3, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    DWORD bytes;
    CHECK(ReadFile(file, pulled, sizeof(pulled), &bytes, 0));
    CHECK(CloseHandle(file));
    CHECK(bytes && !(bytes & 1) && !pulled[bytes / 2 - 1]);
    HANDLE bookmark = EvtCreateBookmark(pulled);
    CHECK(bookmark);
    return bookmark;
}

static void save_bookmark(HANDLE bookmark) {
    DWORD used, count, written;
    CHECK(EvtRender(0, bookmark, RenderBookmark, sizeof(pulled), pulled, &used, &count));
    CHECK(used && used <= sizeof(pulled) && !(used & 1) && !pulled[used / 2 - 1]);
    HANDLE file = CreateFileA(bookmark_path, 0x40000000, 0, 0, 2, 0, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(file, pulled, used, &written, 0) && written == used);
    CHECK(CloseHandle(file));
}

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
    CHECK(index < expected_count);
    render(event, pushed, sizeof(pushed), expected[index]);
    CHECK(ReleaseSemaphore(delivered, 1, 0));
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

static void next_event(HANDLE sub, HANDLE bookmark, const WORD* marker) {
    HANDLE event;
    DWORD count;
    CHECK(EvtNext(sub, 1, &event, 0, 0, &count));
    CHECK(count == 1);
    render(event, pulled, sizeof(pulled), marker);
    CHECK(EvtUpdateBookmark(bookmark, event));
    CHECK(EvtClose(event));
}

static void wait_ready(HANDLE signal, const char* operation) {
    DWORD result = WaitForSingleObject(signal, 4000);
    if (result != WAIT_OBJECT_0) fail(operation, result, __LINE__);
}

void mainCRTStartup(void) {
    HANDLE dll = LoadLibraryW(L"wevtapi.dll");
    CHECK(dll);
#define LOAD(fn) CHECK((fn = GetProcAddress(dll, #fn)) != 0)
    LOAD(EvtSubscribe);
    LOAD(EvtCreateBookmark);
    LOAD(EvtUpdateBookmark);
    LOAD(EvtNext);
    LOAD(EvtRender);
    LOAD(EvtClose);
    HANDLE source = RegisterEventSourceW(0, L"NtemuSubscription");
    CHECK(source);
    WORD flag[2];
    BOOL resume = GetEnvironmentVariableW(L"EVENTLOG_RESUME", flag, 2) != 0;
    HANDLE origin = resume ? load_bookmark() : 0;
    DWORD flags = resume ? StartAfterBookmark | Strict : FutureEvents;
    HANDLE checkpoint = EvtCreateBookmark(0);
    CHECK(checkpoint);
    if (!resume) publish(source, 418, L"ntemu-history");
    expected = resume ? resumed : live;
    expected_count = resume ? 3 : 2;
    // Backlog callbacks can both arrive before the main thread wakes.
    delivered = CreateSemaphoreA(0, 0, expected_count, 0);
    HANDLE signal = CreateEventA(0, 1, 0, 0);
    CHECK(signal && delivered);
    const WORD* query = L"*[System[Provider[@Name='NtemuSubscription'] and EventID=418]]";
    HANDLE poll = EvtSubscribe(0, signal, L"Application", query, origin, 0, 0, flags);
    CHECK(poll);
    HANDLE push = EvtSubscribe(0, 0, L"Application", query, origin, delivered, callback, flags);
    CHECK(push);
    if (origin) CHECK(EvtClose(origin));

    // Drain the persisted backlog before arming the first live wait. The
    // bookmarked record itself and the filtered record must not reappear.
    DWORD i = 0;
    if (resume) {
        for (; i < 2; ++i) {
            next_event(poll, checkpoint, expected[i]);
            wait_ready(delivered, "backlog callback");
        }
    }
    arm(poll, signal);
    publish(source, 419, L"ntemu-excluded");
    for (; i < expected_count; ++i) {
        publish(source, 418, expected[i]);
        wait_ready(signal, "pull wait");
        next_event(poll, checkpoint, expected[i]);
        arm(poll, signal);
        wait_ready(delivered, "callback wait");
    }
    CHECK(EvtClose(push));
    // The second subscription must remain live after the first is closed.
    const WORD* last = resume ? L"ntemu-resumed-after-close" : L"ntemu-after-close";
    publish(source, 418, last);
    wait_ready(signal, "pull after close");
    next_event(poll, checkpoint, last);
    arm(poll, signal);
    CHECK(__atomic_load_n(&callbacks, __ATOMIC_RELAXED) == expected_count);
    CHECK(EvtClose(poll));
    save_bookmark(checkpoint);
    CHECK(EvtClose(checkpoint));
    if (!resume) {
        publish(source, 418, resumed[0]);
        publish(source, 419, L"ntemu-gap-excluded");
        publish(source, 418, resumed[1]);
    }
    CHECK(DeregisterEventSource(source));
    CHECK(CloseHandle(signal) && CloseHandle(delivered));
    test_out(resume ? "event bookmark resumed\n" : "event subscription ok\n");
    ExitProcess(0);
}
