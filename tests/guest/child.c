#include "win.h"

void mainCRTStartup(void) {
    test_out("child ok\n");
    ExitProcess(0);
}
