extern "C" {
#include "win.h"
__declspec(dllimport) void throw_from_dll(volatile unsigned* order);
}
#include "unwind.h"

extern "C" void mainCRTStartup() {
    volatile unsigned order = 0;
    try {
        RecordCleanup first{order, 1};
        RecordCleanup second{order, 2};
        throw_from_dll(&order);
        test_fail("DLL returned\n", 1);
    } catch (const Failure& error) {
        if (error.value != 731) test_fail("DLL exception value\n", 2);
        if (order != 4321) test_fail("DLL unwind order\n", 3);
    }
    test_out("unwind_dll ok\n");
    ExitProcess(0);
}
