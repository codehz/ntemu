#include <signal.h>
#include <string.h>
__attribute__((constructor)) static void gate(int argc, char** argv, char** env) {
    if (argc > 2 && !strcmp(argv[1], "--system-process") && !strcmp(argv[2], "LocalService"))
        raise(SIGSTOP);
}
