#include "log.hpp"

#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <unistd.h>

int g_verbose = 1;
int diagnostic_fd = STDERR_FILENO;

void vlogf(const char* fmt, va_list ap) {
    static std::mutex mu;
    char buf[2048];
    va_list copy;
    va_copy(copy, ap);
    int n = vsnprintf(buf, sizeof(buf), fmt, copy);
    va_end(copy);
    if (n < 0) return;
    if (static_cast<size_t>(n) >= sizeof(buf)) n = sizeof(buf) - 1;
    {
        std::lock_guard lk(mu);
        ssize_t unused = write(diagnostic_fd, buf, static_cast<size_t>(n));
        (void)unused;
        if (n == 0 || buf[n - 1] != '\n') unused = write(diagnostic_fd, "\n", 1);
    }
}

void logf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vlogf(fmt, ap);
    va_end(ap);
}
