#include <signal.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((constructor)) static void gate(int argc, char** argv, char** env) {
    const char* arm = getenv("NTEMU_LIFECYCLE_GATE");
    if (arm && argc > 2 && !strcmp(argv[1], "--child") && !unlink(arm))
        raise(SIGSTOP);
}
