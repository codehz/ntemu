#include "win.h"

__declspec(dllimport) HANDLE LoadLibraryW(WORD*);

typedef struct DNSRecord {
    struct DNSRecord *pNext;
    WORD *lpName;
    WORD wType, wDataLength;
    DWORD dwFlags, dwTtl, dwReserved;
    union {
        DWORD dwA;
        BYTE byAAAA[16];
    } Data;
} DNSRecord;

typedef DWORD (__stdcall *DnsQueryFn)(WORD*, WORD, DWORD, void*, DNSRecord**, void*);
typedef DWORD (__stdcall *DnsQueryConfigFn)(DWORD, DWORD, WORD*, void*, void*, DWORD*);
typedef DWORD (__stdcall *DnsFlushFn)(void);
typedef void (__stdcall *DnsFreeFn)(void*, DWORD);

static DnsQueryFn query;
static DnsQueryConfigFn config;
static DnsFlushFn flush;
static DnsFreeFn free_rec;

static void check_a(WORD *name, BYTE a, BYTE b, BYTE c, BYTE d) {
    DNSRecord *rec = 0;
    DWORD rc = query(name, 1, 0, 0, &rec, 0);
    if (rc) test_fail("A query failed\n", rc);
    if (!rec || rec->wType != 1 || rec->wDataLength != 4 || rec->pNext) test_fail("A record shape\n", 2);
    BYTE *p = (BYTE*)&rec->Data.dwA;
    if (p[0] != a || p[1] != b || p[2] != c || p[3] != d) test_fail("A record address\n", 3);
    free_rec(rec, 1);
}

static void check_aaaa(WORD *name, const BYTE *expect) {
    DNSRecord *rec = 0;
    DWORD rc = query(name, 28, 0, 0, &rec, 0);
    if (rc) test_fail("AAAA query failed\n", rc);
    if (!rec || rec->wType != 28 || rec->wDataLength != 16 || rec->pNext) test_fail("AAAA record shape\n", 4);
    for (int i = 0; i < 16; ++i)
        if (rec->Data.byAAAA[i] != expect[i]) test_fail("AAAA record address\n", 5);
    free_rec(rec, 1);
}

void mainCRTStartup(void) {
    HANDLE lib = LoadLibraryW(L"dnsapi.dll");
    if (!lib) test_fail("dnsapi load\n", 1);
    query = (DnsQueryFn)GetProcAddress(lib, "DnsQuery_W");
    config = (DnsQueryConfigFn)GetProcAddress(lib, "DnsQueryConfig");
    flush = (DnsFlushFn)GetProcAddress(lib, "DnsFlushResolverCache");
    free_rec = (DnsFreeFn)GetProcAddress(lib, "DnsFree");
    if (!query || !config || !flush || !free_rec) test_fail("dnsapi exports\n", 6);

    // Cold start: no service is started explicitly; the first calls must
    // demand-start the original Dnscache service through the SCM.
    DWORD servers[64], bytes = sizeof(servers);
    DWORD rc = config(6, 0, 0, 0, servers, &bytes);
    if (rc || bytes < 8 || servers[0] != 1 || servers[1] != 0x350200c0) test_fail("DNS config\n", rc | 7);

    check_a(L"v4.test.", 192, 0, 2, 17);
    static const BYTE v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17};
    check_aaaa(L"v6.test.", v6);

    // DNS_ERROR_RCODE_NAME_ERROR (NXDOMAIN) must not return stale data.
    DNSRecord *rec = 0;
    rc = query(L"missing.test.", 1, 0, 0, &rec, 0);
    if (rc != 9003u) test_fail("NXDOMAIN status\n", rc | 1);
    if (rec) test_fail("NXDOMAIN records\n", 8);

    // Positive cache: the second query must be answered locally.
    check_a(L"cache.test.", 192, 0, 2, 0x23);
    check_a(L"cache.test.", 192, 0, 2, 0x23);

    // Explicit flush: the same name must be fetched again afterwards.
    check_a(L"flush.test.", 192, 0, 2, 0x21);
    if (!flush()) test_fail("flush failed\n", 9);
    check_a(L"flush.test.", 192, 0, 2, 0x22);

    // TTL expiry: cached at first, still cached immediately, fresh after
    // the responder's 2-second TTL elapses.
    check_a(L"short.test.", 192, 0, 2, 0x18);
    check_a(L"short.test.", 192, 0, 2, 0x18);
    Sleep(3000);
    check_a(L"short.test.", 192, 0, 2, 0x19);

    test_out("dns_client ok\n");
    ExitProcess(0);
}
