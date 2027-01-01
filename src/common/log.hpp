#pragma once
#include <cstdarg>
#include <cstdio>

// NTEMU_LOG: 0 quiet, 1 info (default), 2 syscalls, 3 verbose.
extern int g_verbose;
extern int diagnostic_fd;

void logf(const char* fmt, ...);
void vlogf(const char* fmt, va_list ap);

#define LOG_INFO(...) \
    do { if (g_verbose >= 1) logf(__VA_ARGS__); } while (0)
#define LOG_WARN(...) logf(__VA_ARGS__)
#define LOG_TRACE(...) \
    do { if (g_verbose >= 2) logf(__VA_ARGS__); } while (0)
