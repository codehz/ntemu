#include "win.h"

typedef unsigned long long REGHANDLE;
typedef struct {
    DWORD a;
    WORD b, c;
    BYTE tail[8];
} GUID;
typedef struct {
    WORD id;
    BYTE version, channel, level, opcode;
    WORD task;
    unsigned long long keyword;
} EVENT_DESCRIPTOR;
typedef struct {
    ULONG_PTR ptr;
    DWORD size, reserved;
} EVENT_DATA_DESCRIPTOR;

__declspec(dllimport) DWORD __stdcall EventRegister(const GUID*, void*, void*, REGHANDLE*);
__declspec(dllimport) BYTE __stdcall EventEnabled(REGHANDLE, const EVENT_DESCRIPTOR*);
__declspec(dllimport) DWORD __stdcall EventWrite(REGHANDLE, const EVENT_DESCRIPTOR*, DWORD, EVENT_DATA_DESCRIPTOR*);
__declspec(dllimport) DWORD __stdcall EventUnregister(REGHANDLE);
__declspec(dllimport) void __stdcall GetSystemTimeAsFileTime(unsigned long long*);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameW(HANDLE, WORD*, DWORD);

// winhttp.dll WEVT_TEMPLATE: Microsoft-Windows-WinHttp/Operational, not Application.
// EventLog-Application enables this provider with MatchAnyKeyword = bit 61.
static const GUID provider = {0x7d44233d, 0x3055, 0x4b9c, {0xba, 0x64, 0x0d, 0x47, 0xca, 0x40, 0xa2, 0x32}};
static const EVENT_DESCRIPTOR event = {1053, 0, 18, 4, 0, 0, 0x2000000000000000ULL};

static void hex32(char* dst, DWORD value) {
    for (int i = 7; i >= 0; --i) {
        dst[i] = "0123456789abcdef"[value & 15];
        value >>= 4;
    }
}

static void report(const char* api, DWORD status) {
    char text[] = "=0x00000000\n";
    hex32(text + 3, status);
    test_out(api);
    test_out(text);
}

void mainCRTStartup(void) {
    static WORD path[32768];
    DWORD length = GetModuleFileNameW(0, path, 32768);
    if (!length || length >= 32768) test_fail("GetModuleFileNameW failed\n", 1);
    DWORD base = length;
    while (base && path[base - 1] != '\\' && path[base - 1] != '/') --base;

    // A reserved, synthetic Host; no network request is made.
    static char marker[] = "ntemu-eventwrite-test-0000000000000000-00000000.invalid";
    WORD host[sizeof(marker)];
    unsigned long long now;
    GetSystemTimeAsFileTime(&now);
    char* stamp = marker + sizeof("ntemu-eventwrite-test-") - 1;
    hex32(stamp, now >> 32);
    hex32(stamp + 8, (DWORD)now);
    hex32(stamp + 17, GetCurrentProcessId());
    for (DWORD i = 0; i < sizeof(marker); ++i) host[i] = marker[i];

    // Five NUL-terminated win:UnicodeString fields: Host, ModulePath,
    // ModuleName, ProcessPath, ProcessName. The emitting module is this PE.
    EVENT_DATA_DESCRIPTOR data[5];
    data[0] = (EVENT_DATA_DESCRIPTOR){(ULONG_PTR)host, sizeof(host), 0};
    data[1] = (EVENT_DATA_DESCRIPTOR){(ULONG_PTR)path, (length + 1) * 2, 0};
    data[2] = (EVENT_DATA_DESCRIPTOR){(ULONG_PTR)(path + base), (length - base + 1) * 2, 0};
    data[3] = data[1];
    data[4] = data[2];

    REGHANDLE handle = 0;
    DWORD status = EventRegister(&provider, 0, 0, &handle);
    report("EventRegister", status);
    if (status) ExitProcess(2);

    // EventWrite can return success without submitting a disabled event.
    DWORD result = 0;
    if (!EventEnabled(handle, &event)) {
        test_out("EventEnabled=0; not written\n");
        result = 3;
    } else {
        test_out("EventEnabled=1\nmarker=");
        test_out(marker);
        test_out("\n");
        status = EventWrite(handle, &event, 5, data);
        report("EventWrite", status);
        if (status) result = 4;
    }
    status = EventUnregister(handle);
    report("EventUnregister", status);
    ExitProcess(result ? result : (status ? 5 : 0));
}
