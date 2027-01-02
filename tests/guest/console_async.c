#include "win.h"

#define CHECK(x) do { if (!(x)) test_fail("console async: " #x "\n", __LINE__); } while (0)
#define FILE_FLAG_OVERLAPPED 0x40000000u
#define STATUS_PENDING 0x103u
#define STATUS_CANCELLED 0xc0000120u
#define ERROR_OPERATION_ABORTED 995u
#define WAIT_IO_COMPLETION 0xc0u
#define PORT_KEY 0x123456789abcdef0ull
#define TIMEOUT_MS 3000u

typedef struct { WORD type, pad; BOOL down; WORD repeat, key, scan, ch; DWORD flags; } Record;
typedef struct { DWORD status, pad; ULONG_PTR information; } IoStatus;
typedef void (__stdcall *Apc)(void*, IoStatus*, DWORD);
typedef DWORD (__stdcall *ReadNative)(HANDLE, HANDLE, Apc, void*, IoStatus*, void*, DWORD, long long*, DWORD*);

__declspec(dllimport) BOOL GetConsoleMode(HANDLE, DWORD*);
__declspec(dllimport) BOOL SetConsoleMode(HANDLE, DWORD);
__declspec(dllimport) BOOL FlushConsoleInputBuffer(HANDLE);
__declspec(dllimport) BOOL WriteConsoleInputW(HANDLE, const Record*, DWORD, DWORD*);
__declspec(dllimport) BOOL ReadConsoleOutputCharacterW(HANDLE, WORD*, DWORD, DWORD, DWORD*);
__declspec(dllimport) DWORD SleepEx(DWORD, BOOL);
__declspec(dllimport) HANDLE CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
__declspec(dllimport) BOOL CancelIoEx(HANDLE, void*);
__declspec(dllimport) DWORD GetLastError(void);

static ReadNative read_native;
static volatile DWORD apc_calls;

static void __stdcall on_read(void* context, IoStatus* io, DWORD reserved) {
    (void)reserved;
    CHECK(context == io);
    CHECK(io->status == 0 && io->information == 1);
    ++apc_calls;
}

static void inject(HANDLE writer, WORD key, WORD scan, WORD ch) {
    Record record = {1, 0, 1, 1, key, scan, ch, 0};
    DWORD n = 0;
    CHECK(WriteConsoleInputW(writer, &record, 1, &n) && n == 1);
}

static void submit(HANDLE reader, HANDLE event, Apc apc, IoStatus* io, BYTE* data) {
    io->status = STATUS_PENDING;
    io->information = (ULONG_PTR)-1;
    *data = 0xcc;
    CHECK(ResetEvent(event));
    CHECK(read_native(reader, event, apc, io, io, data, 1, 0, 0) == STATUS_PENDING);
    CHECK(WaitForSingleObject(event, 0) == WAIT_TIMEOUT);
}

static void completion(HANDLE event, HANDLE port, IoStatus* io, DWORD status, DWORD count) {
    DWORD bytes = (DWORD)-1;
    ULONG_PTR key = 0;
    void* context = 0;
    CHECK(WaitForSingleObject(event, TIMEOUT_MS) == WAIT_OBJECT_0);
    CHECK(io->status == status && io->information == count);
    BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &context, TIMEOUT_MS);
    if (status == STATUS_CANCELLED) CHECK(!ok && GetLastError() == ERROR_OPERATION_ABORTED);
    else CHECK(ok);
    CHECK(bytes == count && key == PORT_KEY && context == io);
}

void mainCRTStartup(void) {
    read_native = (ReadNative)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtReadFile");
    CHECK(read_native);
    HANDLE writer = CreateFileA("CONIN$", 0xc0000000, 3, 0, 3, 0, 0);
    HANDLE reader = CreateFileA("CONIN$", 0xc0000000, 3, 0, 3, FILE_FLAG_OVERLAPPED, 0);
    CHECK(writer != INVALID_HANDLE_VALUE && reader != INVALID_HANDLE_VALUE);
    DWORD mode;
    CHECK(GetConsoleMode(writer, &mode));
    CHECK(SetConsoleMode(writer, mode & ~6u)); // Disable line input and echo.
    CHECK(FlushConsoleInputBuffer(writer));
    HANDLE event = CreateEventA(0, 1, 0, 0);
    CHECK(event);

    // APC routines must be tested before associating the file with a port.
    IoStatus apc, packet, cancelled, closed;
    BYTE a, b, c, d;
    submit(reader, event, on_read, &apc, &a);
    inject(writer, 'A', 30, 'a');
    CHECK(WaitForSingleObject(event, TIMEOUT_MS) == WAIT_OBJECT_0);
    CHECK(a == 'a' && apc.status == 0 && apc.information == 1 && apc_calls == 0);
    CHECK(SleepEx(TIMEOUT_MS, 1) == WAIT_IO_COMPLETION && apc_calls == 1);
    IoStatus implicit;
    BYTE implicit_byte = 0;
    CHECK(read_native(reader, 0, 0, 0, &implicit, &implicit_byte, 1, 0, 0) == STATUS_PENDING);
    CHECK(WaitForSingleObject(reader, 0) == WAIT_TIMEOUT);
    inject(writer, 'D', 32, 'd');
    CHECK(WaitForSingleObject(reader, TIMEOUT_MS) == WAIT_OBJECT_0);
    CHECK(!implicit.status && implicit.information == 1 && implicit_byte == 'd');

    HANDLE output = CreateFileA("CONOUT$", 0xc0000000, 3, 0, 3, FILE_FLAG_OVERLAPPED, 0);
    CHECK(output != INVALID_HANDLE_VALUE);
    ReadNative write_native = (ReadNative)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWriteFile");
    IoStatus written;
    char text[] = "VT";
    CHECK(write_native && write_native(output, event, 0, 0, &written, text, 2, 0, 0) == STATUS_PENDING);
    CHECK(WaitForSingleObject(event, TIMEOUT_MS) == WAIT_OBJECT_0);
    CHECK(!written.status && written.information == 2);
    WORD cells[2];
    DWORD n;
    CHECK(ReadConsoleOutputCharacterW(output, cells, 2, 0, &n) && n == 2 && cells[0] == 'V' && cells[1] == 'T');
    CloseHandle(output);

    HANDLE port = CreateIoCompletionPort(reader, 0, PORT_KEY, 1);
    CHECK(port);
    submit(reader, event, 0, &packet, &b);
    inject(writer, 'B', 48, 'b');
    completion(event, port, &packet, 0, 1);
    CHECK(b == 'b');

    // CancelIoEx targets one IOSB only, even with a second pending request.
    HANDLE other = CreateEventA(0, 1, 0, 0);
    CHECK(other);
    submit(reader, other, 0, &closed, &d);
    submit(reader, event, 0, &cancelled, &c);
    CHECK(CancelIoEx(reader, &cancelled));
    completion(event, port, &cancelled, STATUS_CANCELLED, 0);
    CHECK(c == 0xcc);
    CHECK(WaitForSingleObject(other, 0) == WAIT_TIMEOUT && closed.status == STATUS_PENDING);
    CHECK(CloseHandle(reader));
    completion(other, port, &closed, STATUS_CANCELLED, 0);
    CloseHandle(other);
    CHECK(d == 0xcc);

    CHECK(SetConsoleMode(writer, mode));
    CloseHandle(writer);
    CloseHandle(port);
    CloseHandle(event);
    test_out("console async ok\n");
    ExitProcess(0);
}
