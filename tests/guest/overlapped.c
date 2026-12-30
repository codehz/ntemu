// Overlapped file offsets, pending pipe cancellation, events, APC and IOCP.
#include "win.h"

typedef struct {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    DWORD Offset;
    DWORD OffsetHigh;
    HANDLE hEvent;
} OVERLAPPED;

typedef void (__stdcall *CompletionRoutine)(DWORD, DWORD, OVERLAPPED*);

__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) BOOL __stdcall TerminateThread(HANDLE, DWORD);
__declspec(dllimport) BOOL __stdcall ReadFileEx(HANDLE, void*, DWORD, OVERLAPPED*, CompletionRoutine);
__declspec(dllimport) BOOL __stdcall WriteFileEx(HANDLE, const void*, DWORD, OVERLAPPED*, CompletionRoutine);
__declspec(dllimport) BOOL __stdcall CancelIoEx(HANDLE, OVERLAPPED*);
__declspec(dllimport) BOOL __stdcall GetOverlappedResult(HANDLE, OVERLAPPED*, DWORD*, BOOL);
__declspec(dllimport) HANDLE __stdcall CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL __stdcall GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
__declspec(dllimport) DWORD __stdcall SleepEx(DWORD, BOOL);

#define ERROR_IO_PENDING 997u
#define ERROR_OPERATION_ABORTED 995u
#define FILE_FLAG_OVERLAPPED 0x40000000u
#define STATUS_CANCELLED 0xc0000120u

static char g_file[600];
static char g_pipe[128];

static volatile DWORD g_apc_err, g_apc_bytes, g_apc_calls;
static OVERLAPPED* volatile g_apc_ovl;

static void __stdcall on_io(DWORD err, DWORD bytes, OVERLAPPED* ovl) {
    g_apc_err = err;
    g_apc_bytes = bytes;
    g_apc_ovl = ovl;
    ++g_apc_calls;
}

static void zero_ovl(OVERLAPPED* o) {
    test_zero(o, sizeof(*o));
}

static void expect_pending(BOOL ok) {
    if (ok || GetLastError() != ERROR_IO_PENDING) test_fail("expected pending\n", 20);
}

static void wait_for_apcs(DWORD target) {
    for (int i = 0; i < 50 && g_apc_calls < target; ++i) SleepEx(100, 1);
    if (g_apc_calls != target) test_fail("apc wait\n", 23);
}

static HANDLE make_pipe_pair(const char* name, HANDLE* cli_out) {
    test_copy(g_pipe, name);
    HANDLE srv = CreateNamedPipeA(g_pipe, 3 | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, 0);
    if (srv == INVALID_HANDLE_VALUE) test_fail("create pipe\n", 21);
    HANDLE cli = CreateFileA(g_pipe, 0xC0000000, 0, 0, 3, 0, 0);
    if (cli == INVALID_HANDLE_VALUE) test_fail("open pipe\n", 22);
    *cli_out = cli;
    return srv;
}

static void test_file_offsets(void) {
    test_sibling(g_file, sizeof(g_file), "nt-ovl-file.tmp");
    DeleteFileA(g_file);
    HANDLE h = CreateFileA(g_file, 0xC0000000, 7, 0, 2, FILE_FLAG_OVERLAPPED, 0);
    if (h == INVALID_HANDLE_VALUE) test_fail("file create\n", 1);

    OVERLAPPED o;
    DWORD n = 0;
    zero_ovl(&o);
    o.Offset = 0;
    if (!WriteFile(h, "0123456789", 10, &n, &o)) expect_pending(0);
    if (!GetOverlappedResult(h, &o, &n, 1) || n != 10) test_fail("file write base\n", 2);

    zero_ovl(&o);
    o.Offset = 4;
    if (!WriteFile(h, "abcd", 4, &n, &o)) expect_pending(0);
    if (!GetOverlappedResult(h, &o, &n, 1) || n != 4) test_fail("file write offset\n", 3);

    char buf[16];
    zero_ovl(&o);
    o.Offset = 2;
    if (!ReadFile(h, buf, 5, &n, &o)) expect_pending(0);
    if (!GetOverlappedResult(h, &o, &n, 1) || n != 5 || buf[0] != '2' || buf[1] != '3' || buf[2] != 'a' ||
        buf[3] != 'b' || buf[4] != 'c') test_fail("file read offset\n", 4);

    zero_ovl(&o);
    o.Offset = 8;
    if (!ReadFile(h, buf, 2, &n, &o)) expect_pending(0);
    if (!GetOverlappedResult(h, &o, &n, 1) || n != 2 || buf[0] != '8' || buf[1] != '9')
        test_fail("file read tail\n", 5);

    CloseHandle(h);
    DeleteFileA(g_file);
}

static void test_apc(void) {
    test_sibling(g_file, sizeof(g_file), "nt-ovl-apc.tmp");
    DeleteFileA(g_file);
    HANDLE h = CreateFileA(g_file, 0xC0000000, 7, 0, 2, FILE_FLAG_OVERLAPPED, 0);
    if (h == INVALID_HANDLE_VALUE) test_fail("apc file create\n", 10);

    OVERLAPPED o;
    zero_ovl(&o);
    o.Offset = 0;
    if (!WriteFileEx(h, "APC!", 4, &o, on_io)) test_fail("WriteFileEx\n", 11);
    wait_for_apcs(1);
    if (g_apc_err != 0 || g_apc_bytes != 4 || g_apc_ovl != &o) test_fail("WriteFileEx APC\n", 12);

    char buf[8];
    test_zero(buf, sizeof(buf));
    zero_ovl(&o);
    o.Offset = 0;
    if (!ReadFileEx(h, buf, 4, &o, on_io)) test_fail("ReadFileEx\n", 13);
    wait_for_apcs(2);
    if (g_apc_err != 0 || g_apc_bytes != 4 || g_apc_ovl != &o || buf[0] != 'A' || buf[1] != 'P' ||
        buf[2] != 'C' || buf[3] != '!') test_fail("ReadFileEx APC\n", 14);
    CloseHandle(h);

    HANDLE cli = 0;
    HANDLE srv = make_pipe_pair("\\\\.\\pipe\\nt-ovl-apc-pipe", &cli);
    test_zero(buf, sizeof(buf));
    zero_ovl(&o);
    o.Offset = 0;
    if (!ReadFileEx(srv, buf, 8, &o, on_io)) test_fail("pipe ReadFileEx\n", 16);
    if (SleepEx(1, 1) != 0 || g_apc_calls != 2) test_fail("pipe APC early\n", 17);
    DWORD n = 0;
    if (!WriteFile(cli, "ping", 4, &n, 0) || n != 4) test_fail("pipe write\n", 18);
    wait_for_apcs(3);
    if (g_apc_err != 0 || g_apc_bytes != 4 || g_apc_ovl != &o || buf[0] != 'p' || buf[1] != 'i' ||
        buf[2] != 'n' || buf[3] != 'g') test_fail("pipe ReadFileEx APC\n", 19);
    CloseHandle(cli);
    CloseHandle(srv);
    DeleteFileA(g_file);
}

static void test_iocp_cancel(void) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    if (!port) test_fail("iocp create\n", 30);
    HANDLE cli = 0;
    HANDLE srv = make_pipe_pair("\\\\.\\pipe\\nt-ovl-iocp-pipe", &cli);
    if (CreateIoCompletionPort(srv, port, 0x1234, 0) != port) test_fail("iocp associate\n", 31);

    char buf[16];
    test_zero(buf, sizeof(buf));
    OVERLAPPED o;
    zero_ovl(&o);
    o.Offset = 0;
    DWORD n = 0;
    expect_pending(ReadFile(srv, buf, 8, &n, &o));
    if (WaitForSingleObject(srv, 0) != WAIT_TIMEOUT) test_fail("file wait pending\n", 33);
    HANDLE alias;
    HANDLE self = GetCurrentProcess();
    if (!DuplicateHandle(self, srv, self, &alias, 0, 0, 2) || !CloseHandle(alias) ||
        WaitForSingleObject(srv, 0) != WAIT_TIMEOUT) test_fail("duplicate close\n", 52);
    if (!WriteFile(cli, "hello", 5, &n, 0) || n != 5) test_fail("iocp write\n", 34);
    if (WaitForSingleObject(srv, 2000) != WAIT_OBJECT_0) test_fail("file wait complete\n", 35);
    DWORD got = 0;
    if (!GetOverlappedResult(srv, &o, &got, 0) || got != 5 || buf[0] != 'h' || buf[4] != 'o')
        test_fail("iocp read result\n", 36);
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    void* ctx = 0;
    if (!GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) || key != 0x1234 ||
        ctx != (void*)&o || bytes != 5) test_fail("iocp packet\n", 37);

    // A low-bit hEvent signals its event but must not queue a completion packet.
    HANDLE ev = CreateEventA(0, 1, 0, 0);
    if (!ev) test_fail("lowbit event\n", 38);
    zero_ovl(&o);
    o.hEvent = (HANDLE)((ULONG_PTR)ev | 1);
    expect_pending(ReadFile(srv, buf, 8, &n, &o));
    if (!CancelIoEx(srv, &o)) test_fail("CancelIoEx lowbit\n", 39);
    if (WaitForSingleObject(ev, 2000) != WAIT_OBJECT_0) test_fail("lowbit signal\n", 40);
    if (GetOverlappedResult(srv, &o, &got, 0) || GetLastError() != ERROR_OPERATION_ABORTED)
        test_fail("lowbit cancel status\n", 41);
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT)
        test_fail("lowbit suppressed iocp\n", 42);
    CloseHandle(ev);

    // CancelIoEx with a null overlapped cancels every pending request on the handle.
    HANDLE ev2 = CreateEventA(0, 1, 0, 0);
    if (!ev2) test_fail("cancel event\n", 43);
    zero_ovl(&o);
    o.hEvent = ev2;
    expect_pending(ReadFile(srv, buf, 8, &n, &o));
    if (!CancelIoEx(srv, 0)) test_fail("CancelIoEx all\n", 44);
    if (WaitForSingleObject(ev2, 2000) != WAIT_OBJECT_0) test_fail("cancel all signal\n", 45);
    if (GetOverlappedResult(srv, &o, &got, 0) || GetLastError() != ERROR_OPERATION_ABORTED)
        test_fail("cancel all status\n", 46);
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) || GetLastError() != ERROR_OPERATION_ABORTED ||
        ctx != (void*)&o || key != 0x1234 || bytes != 0)
        test_fail("cancel all iocp\n", 47);
    CloseHandle(ev2);
    // A full pipe must not block the submitting thread; its peer isn't reading.
    static char large[4 * 1024 * 1024];
    zero_ovl(&o);
    expect_pending(WriteFile(srv, large, sizeof(large), &n, &o));
    if (!CancelIoEx(srv, &o) || GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) ||
        GetLastError() != ERROR_OPERATION_ABORTED || ctx != &o) test_fail("cancel blocked write\n", 53);

    // Closing the handle cancels a pending read and signals its event.
    HANDLE ev3 = CreateEventA(0, 1, 0, 0);
    if (!ev3) test_fail("close event\n", 48);
    zero_ovl(&o);
    o.hEvent = ev3;
    expect_pending(ReadFile(srv, buf, 8, &n, &o));
    if (!CloseHandle(srv)) test_fail("close pending\n", 49);
    if (WaitForSingleObject(ev3, 2000) != WAIT_OBJECT_0) test_fail("close cancel signal\n", 50);
    if (o.Internal != STATUS_CANCELLED) test_fail("close cancel status\n", 51);
    CloseHandle(ev3);
    CloseHandle(cli);
    CloseHandle(port);
}

static void test_cancel_pressure(void) {
    // More than one SQ worth of reads. Reach admission backpressure with
    // no data available, cancel the entire batch, then reuse the same port.
    static OVERLAPPED requests[1100];
    static BYTE data[1100], seen[1100];
    HANDLE writer;
    HANDLE reader = make_pipe_pair("\\\\.\\pipe\\nt-ovl-pressure", &writer);
    HANDLE port = CreateIoCompletionPort(reader, 0, 42, 1);
    if (!port) test_fail("pressure port\n", 54);
    DWORD n, accepted = 0;
    for (; accepted < 1100; ++accepted) {
        if (ReadFile(reader, &data[accepted], 1, &n, &requests[accepted])) test_fail("unexpected data\n", 55);
        if (GetLastError() != ERROR_IO_PENDING) break;
    }
    if (accepted <= 256 || accepted == 1100 || requests[accepted].Internal != 0xc000009a ||
        !CancelIoEx(reader, 0)) test_fail("pressure cancel\n", 56);
    ULONG_PTR key;
    void* ctx;
    for (DWORD i = 0; i < accepted; ++i) {
        if (GetQueuedCompletionStatus(port, &n, &key, &ctx, 3000) || GetLastError() != ERROR_OPERATION_ABORTED ||
            n || key != 42) test_fail("pressure completion\n", 57);
        ULONG_PTR offset = (ULONG_PTR)ctx - (ULONG_PTR)requests;
        if (offset >= accepted * sizeof(OVERLAPPED) || offset % sizeof(OVERLAPPED) ||
            seen[offset / sizeof(OVERLAPPED)]++) test_fail("duplicate cancel\n", 58);
    }
    expect_pending(ReadFile(reader, data, 1, &n, requests));
    if (!WriteFile(writer, "r", 1, &n, 0) || !GetQueuedCompletionStatus(port, &n, &key, &ctx, 2000) ||
        n != 1 || ctx != requests || data[0] != 'r') test_fail("pressure recovery\n", 59);
    CloseHandle(reader);
    CloseHandle(writer);
    CloseHandle(port);
}

typedef struct {
    HANDLE reader, ready, go;
} CloseRace;

static DWORD __stdcall race_close(void* arg) {
    CloseRace* r = arg;
    if (!SetEvent(r->ready) || WaitForSingleObject(r->go, 3000) != WAIT_OBJECT_0 || !CloseHandle(r->reader))
        test_fail("race close\n", 60);
    return 0;
}

static void test_close_race(void) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    if (!port) test_fail("race port\n", 61);
    for (DWORD round = 1; round <= 16; ++round) {
        HANDLE writer;
        CloseRace r;
        r.reader = make_pipe_pair("\\\\.\\pipe\\nt-ovl-close-race", &writer);
        r.ready = CreateEventA(0, 1, 0, 0);
        r.go = CreateEventA(0, 1, 0, 0);
        if (!r.ready || !r.go || CreateIoCompletionPort(r.reader, port, round, 1) != port)
            test_fail("race setup\n", 62);

        // Alternate first submission with a batch already owned by the ring.
        OVERLAPPED ops[8];
        BYTE data[8], seen[8];
        test_zero(ops, sizeof(ops));
        test_zero(seen, sizeof(seen));
        DWORD n, count = (round & 1) ? 8 : 0;
        for (DWORD i = 0; i < count; ++i) expect_pending(ReadFile(r.reader, data+i, 1, &n, ops+i));
        HANDLE thread = CreateThread(0, 0, race_close, &r, 0, 0);
        if (!thread || WaitForSingleObject(r.ready, 3000) != WAIT_OBJECT_0 || !SetEvent(r.go))
            test_fail("race start\n", 63);
        if (count) {
            if (!CancelIoEx(r.reader, (round & 2) ? ops : 0)) {
                DWORD err = GetLastError();
                if (err != 6 && err != 1168) test_fail("race cancel\n", 64); // invalid handle or not found
            }
        } else {
            if (ReadFile(r.reader, data, 1, &n, ops)) test_fail("race data\n", 65);
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) count = 1;
            else if (err != 6 && err != ERROR_OPERATION_ABORTED) test_fail("race submit\n", 66);
        }
        if (WaitForSingleObject(thread, 3000) != WAIT_OBJECT_0) test_fail("race drain\n", 67);

        // With the writer still open, only cancellation can complete a read.
        // Last close must already have posted exactly one packet per admission.
        ULONG_PTR key;
        void* ctx;
        for (DWORD i = 0; i < count; ++i) {
            if (GetQueuedCompletionStatus(port, &n, &key, &ctx, 0) || GetLastError() != ERROR_OPERATION_ABORTED ||
                n || key != round) test_fail("race packet\n", 68);
            ULONG_PTR offset = (ULONG_PTR)ctx - (ULONG_PTR)ops;
            if (offset >= count * sizeof(*ops) || offset % sizeof(*ops) || seen[offset / sizeof(*ops)]++ ||
                ops[i].Internal != STATUS_CANCELLED || ops[i].InternalHigh) test_fail("race completion\n", 69);
        }
        if (GetQueuedCompletionStatus(port, &n, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT)
            test_fail("race extra packet\n", 70);
        CloseHandle(thread);
        CloseHandle(r.go);
        CloseHandle(r.ready);
        CloseHandle(writer);
    }
    CloseHandle(port);
}

typedef struct {
    HANDLE reader, ready, park;
    ULONG_PTR base;
    OVERLAPPED ops[16];
    BYTE data[16];
} KillReads;

static DWORD __stdcall issue_and_park(void* arg) {
    KillReads* r = arg;
    OVERLAPPED stack_ops[16];
    BYTE stack_data[16];
    OVERLAPPED* ops = r->base ? r->ops : stack_ops;
    BYTE* data = r->base ? r->data : stack_data;
    DWORD n;
    test_zero(ops, sizeof(r->ops));
    r->base = (ULONG_PTR)ops;
    for (DWORD i = 0; i < 16; ++i) expect_pending(ReadFile(r->reader, data+i, 1, &n, ops+i));
    SetEvent(r->ready);
    if (WaitForSingleObject(r->park, 10000) == WAIT_OBJECT_0) return 42;
    test_fail("issuer resumed\n", 71);
    return 1;
}

static void test_kill_reads(void) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    for (DWORD round = 1; round <= 24; ++round) {
        HANDLE writer;
        KillReads r;
        BOOL returning = round % 3 == 1;
        r.base = returning ? (ULONG_PTR)r.ops : 0;
        r.reader = make_pipe_pair("\\\\.\\pipe\\nt-ovl-kill", &writer);
        r.ready = CreateEventA(0, 1, 0, 0);
        r.park = CreateEventA(0, 1, 0, 0);
        if (!port || !r.ready || !r.park || CreateIoCompletionPort(r.reader, port, round, 1) != port)
            test_fail("kill setup\n", 72);
        HANDLE victim = CreateThread(0, 0, issue_and_park, &r, 0, 0);
        if (!victim || WaitForSingleObject(r.ready, 3000) != WAIT_OBJECT_0) test_fail("issuer ready\n", 73);
        DWORD n;
        BYTE data;
        OVERLAPPED live;
        zero_ovl(&live);
        BOOL closing = round % 3 == 0;
        if (!closing) expect_pending(ReadFile(r.reader, &data, 1, &n, &live));
        // Leave some requests for exit even when explicit cancellation wins.
        if (round % 3 == 2 && !CancelIoEx(r.reader, (OVERLAPPED*)r.base)) test_fail("kill cancel\n", 74);
        if (returning) SetEvent(r.park);
        else if (!TerminateThread(victim, 42)) test_fail("kill thread\n", 75);
        if (closing && !CloseHandle(r.reader)) test_fail("kill close\n", 76);
        if (WaitForSingleObject(victim, 3000) != WAIT_OBJECT_0) test_fail("kill wait\n", 77);

        // Thread signal is a barrier for both IOSB and completion publication.
        ULONG_PTR key;
        void* ctx;
        BYTE seen[16];
        test_zero(seen, sizeof(seen));
        for (DWORD i = 0; i < 16; ++i) {
            if (returning && r.ops[i].Internal != STATUS_CANCELLED) test_fail("issuer status\n", 89);
            if (GetQueuedCompletionStatus(port, &n, &key, &ctx, 0) || GetLastError() != ERROR_OPERATION_ABORTED ||
                n || key != round) test_fail("kill packet\n", 78);
            ULONG_PTR off = (ULONG_PTR)ctx - r.base;
            if (off % sizeof(live) || off / sizeof(live) >= 16 || seen[off / sizeof(live)]++)
                test_fail("kill duplicate\n", 79);
        }
        if (!closing) {
            if (!WriteFile(writer, "x", 1, &n, 0) || n != 1 ||
                !GetQueuedCompletionStatus(port, &n, &key, &ctx, 3000) || key != round ||
                ctx != &live || n != 1 || data != 'x') test_fail("live issuer\n", 80);
            CloseHandle(r.reader);
        }
        if (GetQueuedCompletionStatus(port, &n, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT)
            test_fail("kill extra packet\n", 81);
        CloseHandle(writer);
        CloseHandle(victim);
        CloseHandle(r.ready);
        CloseHandle(r.park);
    }
    CloseHandle(port);
}

struct Writer {
    HANDLE pipe, start;
};

static DWORD __stdcall race_write(void* arg) {
    struct Writer* w = arg;
    DWORD n;
    if (WaitForSingleObject(w->start, 5000) || !WriteFile(w->pipe, "x", 1, &n, 0) || n != 1)
        test_fail("race writer\n", 81);
    return 0;
}

static void test_completion_race(void) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    OVERLAPPED o;
    for (DWORD i = 1; i <= 16; ++i) {
        struct Writer w;
        HANDLE reader = make_pipe_pair("\\\\.\\pipe\\nt-ovl-complete", &w.pipe);
        w.start = CreateEventA(0, 0, 0, 0);
        zero_ovl(&o);
        o.hEvent = CreateEventA(0, 1, 0, 0);
        if (!port || !w.start || !o.hEvent || CreateIoCompletionPort(reader, port, i, 0) != port)
            test_fail("race setup\n", 82);
        char data = 0;
        DWORD n;
        expect_pending(ReadFile(reader, &data, 1, &n, &o));
        HANDLE writer = CreateThread(0, 0, race_write, &w, 0, 0);
        if (!writer || !SetEvent(w.start)) test_fail("race start\n", 83);
        if (!CancelIoEx(reader, &o) && GetLastError() != 1168) test_fail("race cancel result\n", 84);
        if (WaitForSingleObject(o.hEvent, 5000)) test_fail("race event\n", 85);
        BOOL success = o.Internal == 0;
        if (success ? (o.InternalHigh != 1 || data != 'x') : (o.Internal != STATUS_CANCELLED || o.InternalHigh))
            test_fail("race iosb\n", 86);
        ULONG_PTR key;
        void* ctx;
        BOOL ok = GetQueuedCompletionStatus(port, &n, &key, &ctx, 5000);
        if (!!ok != success || (!ok && GetLastError() != ERROR_OPERATION_ABORTED) ||
            key != i || ctx != &o || n != o.InternalHigh) test_fail("race packet\n", 87);
        if (WaitForSingleObject(writer, 5000)) test_fail("race join\n", 88);
        CloseHandle(writer);
        CloseHandle(w.start);
        CloseHandle(reader);
        CloseHandle(w.pipe);
        CloseHandle(o.hEvent);
        if (GetQueuedCompletionStatus(port, &n, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT)
            test_fail("extra race packet\n", 89);
    }
    CloseHandle(port);
}

void mainCRTStartup(void) {
    test_file_offsets();
    test_apc();
    test_iocp_cancel();
    test_cancel_pressure();
    test_close_race();
    test_kill_reads();
    test_completion_race();
    test_out("overlapped ok\n");
    ExitProcess(0);
}
