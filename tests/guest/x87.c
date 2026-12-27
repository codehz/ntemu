#include "win.h"

typedef struct {
    DWORD code, flags;
    void* nested;
    ULONG_PTR address;
} Record;

typedef struct {
    BYTE home[48];
    DWORD flags;
    BYTE registers[196];
    ULONG_PTR rip;
    WORD control, status;
    BYTE tags;
} Context;

typedef struct {
    Record* record;
    Context* context;
} Exception;

__declspec(dllimport) HANDLE AddVectoredExceptionHandler(DWORD first, long (*handler)(Exception*));
__declspec(dllimport) DWORD RemoveVectoredExceptionHandler(HANDLE handle);

enum { OVERFLOW, UNDERFLOW, INVALID };
static volatile int scenario, caught;
static const WORD unmasked = 0x037e;

static long handle_fault(Exception* e) {
    Context* c = e->context;
    DWORD code = scenario == INVALID ? 0xc0000090 : 0xc0000092;
    if (caught || e->record->code != code || e->record->flags)
        test_fail("exception record\n", 2);
    // The pending fault is delivered at FWAIT, not the preceding x87 instruction.
    if (e->record->address != c->rip || *(BYTE*)c->rip != 0x9b || !(c->flags & 8))
        test_fail("fault context\n", 3);
    // IE and ES for all three; SF for stack faults, C1 only for overflow.
    WORD status = scenario == OVERFLOW ? 0x2c1 : scenario == UNDERFLOW ? 0xc1 : 0x81;
    BYTE tags = scenario == OVERFLOW ? 0xff : scenario == UNDERFLOW ? 0 : 0xc0;
    if (c->control != unmasked || (c->status & 0x2ff) != status || c->tags != tags)
        test_fail("x87 state\n", 4);
    caught = 1;
    // Retry FWAIT with an empty stack and no pending exception.
    c->status = 0;
    c->tags = 0;
    return -1;
}

void mainCRTStartup(void) {
    HANDLE handler = AddVectoredExceptionHandler(1, handle_fault);
    if (!handler) test_fail("install handler\n", 1);
    for (scenario = OVERFLOW; scenario <= INVALID; ++scenario) {
        caught = 0;
        __asm__ volatile("fninit; fldcw %0" :: "m"(unmasked));
        switch (scenario) {
            case OVERFLOW:
                __asm__ volatile("fld1; fld1; fld1; fld1; fld1; fld1; fld1; fld1; fld1; fwait");
                break;
            case UNDERFLOW:
                __asm__ volatile("fstp %st(0); fwait");
                break;
            case INVALID:
                __asm__ volatile("fldz; fldz; fdivp; fwait");
                break;
        }
        int result;
        WORD control, status;
        __asm__ volatile("fnstcw %0; fnstsw %1; fld1; fld1; faddp; fistpl %2; fwait; fninit"
                         : "=m"(control), "=m"(status), "=m"(result));
        if (!caught || control != unmasked || status || result != 2)
            test_fail("x87 recovery\n", 5);
    }
    if (!RemoveVectoredExceptionHandler(handler)) test_fail("remove handler\n", 6);
    test_out("x87 OK\n");
    ExitProcess(0);
}
