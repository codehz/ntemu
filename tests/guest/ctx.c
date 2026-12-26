// Cross-thread GetThreadContext/SetThreadContext through the shared gate page.
#include "win.h"

static volatile DWORD spin_count = 0;
static volatile DWORD hijacked = 0;

static DWORD __stdcall worker(void* param) {
    (void)param;
    for (;;) spin_count++;
}

static void __declspec(noinline) hijack(void) {
    hijacked = 1;
    for (;;) hijacked++;
}

static unsigned long long get64(const unsigned char* p, int offset) {
    unsigned long long v = 0;
    for (int i = 0; i < 8; ++i) v |= (unsigned long long)p[offset + i] << (8 * i);
    return v;
}

static void set64(unsigned char* p, int offset, unsigned long long v) {
    for (int i = 0; i < 8; ++i) p[offset + i] = (unsigned char)(v >> (8 * i));
}

static void set32(unsigned char* p, int offset, unsigned v) {
    for (int i = 0; i < 4; ++i) p[offset + i] = (unsigned char)(v >> (8 * i));
}

void mainCRTStartup(void) {
    DWORD tid = 0;
    HANDLE th = CreateThread(0, 0, worker, 0, 0, &tid);
    if (th == INVALID_HANDLE_VALUE) test_fail("context: create thread failed\n", 1);
    Sleep(50);
    SuspendThread(th);
    unsigned char ctx[0x4D0] __attribute__((aligned(16)));
    test_zero(ctx, sizeof(ctx));
    // CONTEXT_ALL = 0x0010001F.
    set32(ctx, 0x30, 0x0010001F);
    if (!GetThreadContext(th, ctx)) test_fail("context: get failed\n", 2);
    if (get64(ctx, 0xF8) == 0) test_fail("context: empty rip\n", 3);
    set32(ctx, 0x30, 0x0010001F);
    set64(ctx, 0xF8, (unsigned long long)(void*)hijack);
    if (!SetThreadContext(th, ctx)) test_fail("context: set failed\n", 4);
    ResumeThread(th);
    Sleep(100);
    if (!hijacked) test_fail("context: hijack failed\n", 5);
    CloseHandle(th);
    test_out("context ok\n");
    ExitProcess(0);
}
