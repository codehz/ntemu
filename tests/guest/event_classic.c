#include "win.h"

#define CHECK(expr) do { if (!(expr)) test_fail(#expr "\n", __LINE__); } while (0)
__declspec(dllimport) void* __stdcall LoadLibraryW(const WORD*);

// EVENTLOGRECORD on the classic API, not the on-disk EVTX format.
typedef struct {
    DWORD length, reserved, number, generated, written, id;
    WORD type, count, category, flags;
    DWORD closing, strings, sid_size, sid, size, data;
} Record;
_Static_assert(sizeof(Record) == 56, "EVENTLOGRECORD");
static DWORD storage[16384];

void mainCRTStartup(void) {
    void* lib = LoadLibraryW(L"advapi32.dll");
    CHECK(lib);
#define API(result, name, ...) result (__stdcall *name)(__VA_ARGS__) = GetProcAddress(lib, #name); CHECK(name)
    API(HANDLE, RegisterEventSourceW, const WORD*, const WORD*);
    API(BOOL, ReportEventW, HANDLE, WORD, WORD, DWORD, void*, WORD, DWORD, const WORD**, void*);
    API(BOOL, DeregisterEventSource, HANDLE);
    API(HANDLE, OpenEventLogW, const WORD*, const WORD*);
    API(BOOL, ReadEventLogW, HANDLE, DWORD, DWORD, void*, DWORD, DWORD*, DWORD*);
    API(BOOL, CloseEventLog, HANDLE);
    HANDLE source = RegisterEventSourceW(0, L"NtemuProbe");
    CHECK(source);
    const WORD* message = L"ntemu-classic-event";
    BYTE data[] = {1, 0, 0xab, 0xff};
    CHECK(ReportEventW(source, 4, 0, 417, 0, 1, sizeof(data), &message, data));
    CHECK(DeregisterEventSource(source));
    HANDLE log = OpenEventLogW(0, L"Application");
    CHECK(log);
    DWORD bytes = 0, needed = 0;
    CHECK(ReadEventLogW(log, 1 | 8, 0, storage, sizeof(storage), &bytes, &needed));
    CHECK(CloseEventLog(log));
    BYTE* base = (BYTE*)storage;
    for (DWORD pos = 0; pos < bytes;) {
        CHECK(bytes - pos >= sizeof(Record));
        Record* event = (Record*)(base + pos);
        CHECK(event->length >= sizeof(Record) && event->length <= bytes - pos);
        if (event->id == 417) {
            CHECK(event->type == 4 && event->count == 1 && event->number);
            CHECK(event->strings <= event->length - sizeof(L"ntemu-classic-event"));
            WORD* text = (WORD*)(base + pos + event->strings);
            for (DWORD i = 0; i < sizeof(L"ntemu-classic-event") / sizeof(WORD); ++i) CHECK(text[i] == message[i]);
            CHECK(event->size == sizeof(data) && event->data <= event->length - sizeof(data));
            for (DWORD i = 0; i < sizeof(data); ++i) CHECK(base[pos + event->data + i] == data[i]);
            ExitProcess(0);
        }
        pos += event->length;
    }
    test_fail("missing classic event\n", 85);
}
