#include "win.h"

__declspec(dllimport) void RtlCaptureContext(void* ctx);
__declspec(dllimport) DWORD NtRaiseException(void* record, void* ctx, BYTE first);

static __declspec(noinline) void fault(volatile int* p) {
    *p = 42;
}

void mainCRTStartup(void) {
    __declspec(align(16)) ULONG_PTR ctx[0x4D0 / 8];
    ULONG_PTR record[0x98 / 8];
    test_zero(record, sizeof(record));
    record[0] = 0xE0123456;
    __try {
        RtlCaptureContext(ctx);
        record[2] = ctx[0xF8 / 8];
        NtRaiseException(record, ctx, 1);
        test_fail("raise returned\n", 1);
    } __except (_exception_code() == 0xE0123456) {
        test_out("seh ");
    }
    __try {
        fault((volatile int*)1);
        test_fail("write succeeded\n", 2);
    } __except (_exception_code() == 0xC0000005) {
        test_out("ok\n");
    }
    ExitProcess(0);
}
