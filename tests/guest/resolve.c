#include "winsock.h"

typedef struct Result {
    int flags, family, type, protocol;
    ULONG_PTR size;
    void* name;
    BYTE* address;
    struct Result* next;
} Result;
WS int getaddrinfo(const char*, const char*, Result*, Result**);
WS int GetAddrInfoW(const unsigned short*, const unsigned short*, Result*, Result**);
WS void freeaddrinfo(Result*);
WS void FreeAddrInfoW(Result*);

static void check(int family, int wide) {
    Result hints = {0, family, 1, 6}, *list = 0;
    int rc = wide ? GetAddrInfoW(L"localhost", L"8080", &hints, &list)
                  : getaddrinfo("localhost", "8080", &hints, &list);
    if (rc) test_fail(family == 2 ? "lookup v4\n" : "lookup v6\n", rc);
    int found = 0;
    for (Result* r = list; r; r = r->next) {
        BYTE* a = r->address;
        if (r->family != family || r->size != (family == 2 ? 16 : 28) || !a || a[0] != family ||
            a[2] != 0x1f || a[3] != 0x90) test_fail("resolver sockaddr\n", 2);
        if (family == 2) found |= a[4] == 127 && !a[5] && !a[6] && a[7] == 1;
        else {
            int i = 8;
            while (i < 23 && !a[i]) ++i;
            found |= i == 23 && a[23] == 1;
        }
    }
    if (!found) test_fail("missing loopback\n", 3);
    if (wide) FreeAddrInfoW(list); else freeaddrinfo(list);
}

__declspec(dllimport) const char* __stdcall GetCommandLineA(void);

static void external(void) {
    Result hints = {0, 2, 1, 6}, *list = 0;
    int rc = getaddrinfo("example.org", "443", &hints, &list);
    if (rc) test_fail("example.org lookup failed\n", rc);
    int found = 0;
    for (Result* r = list; r; r = r->next) {
        BYTE* a = r->address;
        if (r->family != 2 || r->size != 16 || !a || a[0] != 2 || a[1] ||
            a[2] != 1 || a[3] != 187) test_fail("external sockaddr\n", 4);
        found |= a[4] && a[4] != 127 && a[4] < 224;
    }
    freeaddrinfo(list);
    if (!found) test_fail("missing external IPv4 address\n", 5);
    test_out("example.org ok\n");
}

void mainCRTStartup(void) {
    ULONG_PTR data[64];
    if (WSAStartup(0x202, data)) test_fail("startup\n", 1);
    check(2, 0);
    const char* cmd = GetCommandLineA();
    const char* end = cmd;
    while (*end) ++end;
    static const char option[] = " --external";
    if (end - cmd >= (int)sizeof(option) - 1) {
        const char* p = end - (sizeof(option) - 1);
        unsigned i = 0;
        while (option[i] && p[i] == option[i]) ++i;
        if (!option[i]) external();
    }
    check(23, 1);
    WSACleanup();
    test_out("resolve ok\n");
    ExitProcess(0);
}
