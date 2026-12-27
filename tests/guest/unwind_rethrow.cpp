extern "C" {
#include "win.h"
}
#include "unwind.h"

static volatile unsigned order;
static const Failure* original;

__declspec(noinline) static void inner() {
    RecordCleanup frame{order, 2};
    try {
        RecordCleanup local{order, 3};
        throw Failure{57};
    } catch (Failure& error) {
        if (order != 3 || error.value != 57) test_fail("inner catch\n", 1);
        original = &error;
        error.value = 91;
        RecordCleanup handler{order, 4};
        throw;
    }
}

extern "C" void mainCRTStartup() {
    try {
        RecordCleanup outer{order, 1};
        inner();
        test_fail("missing rethrow\n", 2);
    } catch (const Failure& error) {
        if (&error != original || error.value != 91) test_fail("exception identity\n", 3);
        if (order != 3421) test_fail("rethrow cleanup\n", 4);
        RecordCleanup handler{order, 5};
    }
    if (order != 34215) test_fail("outer cleanup\n", 5);
    test_out("unwind_rethrow ok\n");
    ExitProcess(0);
}
