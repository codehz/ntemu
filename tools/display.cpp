#include "display_backend.hpp"
#include <cstdio>
#include <cstdlib>

void nt::display_send(const DisplayPacket& p) {
    if (outgoing.size() >= 1024) std::exit(1);
    outgoing.push_back(p);
}

#ifdef HAVE_WAYLAND
int run_wayland();
#endif
#ifdef HAVE_X11
int run_x11();
#endif

int main() {
    const char* backend = getenv("NTEMU_DISPLAY");
    bool automatic = !backend || !strcmp(backend, "auto");
#ifdef HAVE_X11
    if ((automatic && getenv("DISPLAY")) || (!automatic && !strcmp(backend, "x11"))) {
        int status = run_x11();
        if (status >= 0) return status;
        if (!automatic) {
            fprintf(stderr, "ntdisplay: cannot open X display\n");
            return 1;
        }
    }
#endif
#ifdef HAVE_WAYLAND
    if (automatic || !strcmp(backend, "wayland")) return run_wayland();
#endif
    fprintf(stderr, "ntdisplay: unavailable backend: %s\n", automatic ? "auto" : backend);
    return 1;
}
