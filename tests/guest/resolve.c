#include "win.h"

typedef struct Result {
    int flags, family, type, protocol;
    ULONG_PTR size;
    void* name;
    BYTE* address;
    struct Result* next;
} Result;
#define WS __declspec(dllimport)
WS int WSAStartup(WORD, void*);
WS int WSACleanup(void);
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

void mainCRTStartup(void) {
    ULONG_PTR data[64];
    if (WSAStartup(0x202, data)) test_fail("startup\n", 1);
    check(2, 0);
    check(23, 1);
    WSACleanup();
    test_out("resolve ok\n");
    ExitProcess(0);
}
