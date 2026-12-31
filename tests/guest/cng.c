// Exercise the image's bcrypt.dll, including its KsecDD offset-to-pointer fixups.
#include "win.h"

typedef const WORD* Text;
typedef struct { Text file; DWORD flags; } Image;
typedef struct {
    DWORD interface;
    Text function, provider;
    DWORD properties;
    void* entries;
    Image *user, *kernel;
} Ref;
typedef struct { DWORD count; Ref** refs; } Providers;

__declspec(dllimport) DWORD BCryptOpenAlgorithmProvider(HANDLE*, Text, Text, DWORD);
__declspec(dllimport) DWORD BCryptCloseAlgorithmProvider(HANDLE, DWORD);
__declspec(dllimport) void BCryptFreeBuffer(void*);
typedef DWORD (*Resolve)(Text, DWORD, Text, Text, DWORD, DWORD, DWORD*, Providers**);

static int equal(Text a, Text b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

void mainCRTStartup(void) {
    Resolve resolve = (Resolve)GetProcAddress(GetModuleHandleA("bcrypt.dll"), "BCryptResolveProviders");
    if (!resolve) test_fail("resolve export", 1);
    Text primitive = L"Microsoft Primitive Provider";
    for (int i = 0; i < 2; ++i) {
        HANDLE alg = 0;
        if (BCryptOpenAlgorithmProvider(&alg, L"DSA", i ? primitive : 0, 0) || !alg ||
            BCryptCloseAlgorithmProvider(alg, 0)) test_fail("open DSA", 2);
    }
    DWORD size = 0;
    if (resolve(0, 0, L"dSa", 0, 1, 0, &size, 0) || size <= sizeof(Providers)) test_fail("size", 3);
    static ULONG_PTR storage[512];
    Providers* result = (Providers*)storage;
    DWORD cap = sizeof(Providers);
    if (resolve(0, 5, L"DSA", primitive, 1, 0, &cap, &result) != 0xc0000023u || cap != size ||
        cap > sizeof(storage)) test_fail("small buffer", 4);
    if (resolve(L"Default", 5, L"DSA", L"microsoft primitive provider", 1, 0, &cap, &result) ||
        result != (Providers*)storage || cap != size || result->count != 1) test_fail("retry", 5);
    Ref* dsa = result->refs[0];
    if (dsa->interface != 5 || !equal(dsa->function, L"DSA") || !equal(dsa->provider, primitive) ||
        dsa->kernel || !dsa->user || !equal(dsa->user->file, L"bcryptprimitives.dll")) test_fail("DSA info", 6);
    if (!resolve(0, 2, L"DSA", 0, 1, 0, &size, 0) || !resolve(0, 5, L"DSA", 0, 2, 0, &size, 0) ||
        !resolve(0, 5, L"DSA", L"Missing provider", 1, 0, &size, 0) ||
        !resolve(0, 0, L"Missing algorithm", 0, 1, 0, &size, 0)) test_fail("unexpected match", 7);

    // CRYPT_ALL_FUNCTIONS and CRYPT_MM: no fixed-length name or single-entry reply.
    result = 0;
    if (resolve(0, 7, 0, primitive, 3, 1, &size, &result) || !result) test_fail("KDF providers", 8);
    DWORD found = 0;
    for (DWORD i = 0; i < result->count; ++i) {
        Ref* r = result->refs[i];
        if (r->interface != 7 || !r->user || !r->kernel || !equal(r->user->file, L"bcryptprimitives.dll") ||
            !equal(r->kernel->file, L"cng.sys")) test_fail("KDF images", 9);
        if (equal(r->function, L"SP800_108_CTR_HMAC")) found |= 1;
        if (equal(r->function, L"PBKDF2")) found |= 2;
    }
    if (found != 3) test_fail("KDF names", 10);
    BCryptFreeBuffer(result);
    result = 0;
    if (resolve(L"SSL", 0x10002, 0, 0, 1, 1, &size, &result) || !result || !result->count ||
        !equal(result->refs[0]->provider, L"Microsoft SSL Protocol Provider") ||
        !equal(result->refs[0]->user->file, L"ncryptsslp.dll")) test_fail("SSL context", 11);
    BCryptFreeBuffer(result);
    test_out("cng ok\n");
    ExitProcess(0);
}
