#include "win.h"

void mainCRTStartup(void) {
    *(volatile int*)1 = 42;
    ExitProcess(1);
}
