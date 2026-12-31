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
typedef struct { DWORD count; Text* names; } Names;
typedef DWORD (*EnumFunctions)(DWORD, Text, DWORD, DWORD*, Names**);
typedef DWORD (*EnumProviders)(DWORD, Text, DWORD, Text, DWORD*, Names**);
typedef struct { DWORD interface, flags; Names functions; } Interface;
typedef struct { Text file; DWORD count; Interface** interfaces; } Registration;
typedef struct { Names aliases; Registration *user, *kernel; } Provider;
typedef DWORD (*Query)(Text, DWORD, DWORD, DWORD*, Provider**);

__declspec(dllimport) HANDLE LoadLibraryW(Text);
typedef DWORD (*Protect)(void*, DWORD, DWORD);

static int equal(Text a, Text b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

// Use only fixed fixture bytes. Pass the protected block through the child
// environment so parallel runs never share a file or depend on a writable C:.
static void same_logon(void) {
    HANDLE base = LoadLibraryW(L"cryptbase.dll");
    Protect protect = GetProcAddress(base, "SystemFunction040");
    Protect unprotect = GetProcAddress(base, "SystemFunction041");
    if (!protect || !unprotect) test_fail("memory exports", 20);
    BYTE data[32];
    WORD text[65];
    if (GetEnvironmentVariableW(L"NTEMU_CNG_BLOCK", text, 65) == 64) {
        for (DWORD i = 0; i < 32; ++i) data[i] = (text[2*i] - 'A') * 16 + text[2*i+1] - 'A';
        if (unprotect(data, 16, 2) || unprotect(data + 16, 8, 2) || unprotect(data + 24, 8, 2))
            test_fail("same-logon unprotect", 21);
        for (DWORD i = 0; i < 32; ++i) if (data[i] != i) test_fail("same-logon bytes", 22);
        ExitProcess(0);
    }
    for (DWORD i = 0; i < 32; ++i) data[i] = i;
    if (protect(data, 16, 2) || protect(data + 16, 8, 2) || protect(data + 24, 8, 2))
        test_fail("same-logon protect", 23);
    DWORD changed = 0;
    for (DWORD i = 0; i < 32; ++i) {
        changed |= data[i] != i;
        text[2*i] = 'A' + (data[i] >> 4);
        text[2*i+1] = 'A' + (data[i] & 15);
    }
    text[64] = 0;
    if (!changed || !SetEnvironmentVariableW(L"NTEMU_CNG_BLOCK", text)) test_fail("protect block", 24);
    char exe[600], cmd[] = "cng.exe";
    test_sibling(exe, sizeof(exe), cmd);
    struct STARTUPINFOA si = {sizeof(si)};
    struct PROCESS_INFORMATION pi;
    DWORD code;
    if (!CreateProcessA(exe, cmd, 0, 0, 0, 0, 0, 0, &si, &pi) || WaitForSingleObject(pi.hProcess, 10000) ||
        !GetExitCodeProcess(pi.hProcess, &code) || code) test_fail("same-logon child", 25);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

void mainCRTStartup(void) {
    same_logon();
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
        dsa->kernel || !equal(dsa->user->file, L"bcryptprimitives.dll")) test_fail("DSA info", 6);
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
    HANDLE bcrypt = GetModuleHandleA("bcrypt.dll");
    EnumFunctions functions = (EnumFunctions)GetProcAddress(bcrypt, "BCryptEnumContextFunctions");
    EnumProviders providers = (EnumProviders)GetProcAddress(bcrypt, "BCryptEnumContextFunctionProviders");
    Names *list = 0, *order = 0;
    if (!functions || functions(1, L"SSL", 0x10002, &size, &list) || !list || !list->count ||
        !list->names[0] || !*list->names[0]) test_fail("SSL functions", 12);
    BCryptFreeBuffer(list);
    if (!providers || providers(1, L"Default", 5, L"DSA", &size, &order) || !order ||
        !order->count || !equal(order->names[0], primitive)) test_fail("DSA providers", 13);
    BCryptFreeBuffer(order);
    Query query = (Query)GetProcAddress(bcrypt, "BCryptQueryProviderRegistration");
    Provider* provider = 0;
    if (!query || query(primitive, 3, 5, &size, &provider) || !provider || !provider->user ||
        !equal(provider->user->file, L"bcryptprimitives.dll") || provider->user->count != 1 ||
        provider->user->interfaces[0]->interface != 5) test_fail("provider registration", 14);
    Names functions5 = provider->user->interfaces[0]->functions;
    found = 0;
    for (DWORD i = 0; i < functions5.count; ++i) found |= equal(functions5.names[i], L"DSA");
    if (!found) test_fail("missing DSA", 15);
    BCryptFreeBuffer(provider);
    test_out("cng ok\n");
    ExitProcess(0);
}
