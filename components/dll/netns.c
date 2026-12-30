// x64 Winsock namespace provider. A lookup owns its result until NSPLookupServiceEnd.
// No Windows SDK or CRT is required for this guest component.
typedef unsigned int U32;
typedef unsigned short WCHAR;
typedef unsigned long long Size;
typedef struct { U32 words[4]; } Guid;
typedef struct { void *address; int length; } Address;
typedef struct { Address local, remote; int type, protocol; } Pair;
typedef struct {
    U32 size;
    WCHAR *name;
    Guid *service;
    void *version, *comment;
    U32 space;
    Guid *provider;
    void *context;
    U32 protocol_count;
    void *protocols, *query;
    U32 count;
    Pair *pairs;
    U32 flags;
    void *blob;
} Query;
typedef struct { unsigned short family, port; unsigned char data[24]; } SocketAddress;
typedef struct {
    WCHAR name[256];
    U32 count;
    SocketAddress addresses[32];
} Lookup;
#define IMPORT __declspec(dllimport)
IMPORT void SetLastError(U32);
IMPORT void *GetProcessHeap(void);
IMPORT void *HeapAlloc(void*, U32, Size);
IMPORT int HeapFree(void*, U32, void*);
IMPORT void *CreateFileW(const WCHAR*, U32, U32, void*, U32, U32, void*);
IMPORT int DeviceIoControl(void*, U32, void*, U32, void*, U32, U32*, void*);
IMPORT int CloseHandle(void*);
static int fail(U32 code) { SetLastError(code); return -1; }
static int cleanup(Guid *id) { return 0; }
static int unsupported(void) { return fail(10045); }
static int end(Lookup *lookup) {
    HeapFree(GetProcessHeap(), 0, lookup);
    return 0;
}
static int begin(Guid *id, Query *query, void *class_info, U32 flags, Lookup **handle) {
    if (!query || !query->name || !*query->name) return fail(11001);
    Lookup *lookup = HeapAlloc(GetProcessHeap(), 8, sizeof(Lookup));
    if (!lookup) return fail(10055);
    for (U32 i = 0; query->name[i]; ++i) {
        if (i == 255) { end(lookup); return fail(11001); }
        lookup->name[i] = query->name[i];
    }
    void *file = CreateFileW(L"\\\\.\\Nsi", 0, 3, 0, 3, 0, 0);
    if (file == (void*)-1) { end(lookup); return fail(10107); }
    U32 bytes;
    int ok = DeviceIoControl(file, 0x122003, lookup, sizeof(*lookup), 0, 0, &bytes, 0);
    CloseHandle(file);
    if (!ok || !lookup->count) { end(lookup); return fail(11001); }
    *handle = lookup;
    return 0;
}
static int next(Lookup *lookup, U32 flags, U32 *size, Query *result) {
    if (!lookup->count) return fail(10110);
    U32 n = lookup->count, chars = 1;
    while (lookup->name[chars - 1]) ++chars;
    U32 need = sizeof(Query) + n * (sizeof(Pair) + 2 * sizeof(SocketAddress)) + chars * 2;
    if (*size < need) { *size = need; return fail(10014); }
    *size = need;
    for (U32 i = 0; i < need; ++i) ((volatile unsigned char*)result)[i] = 0;
    result->size = sizeof(Query);
    result->space = 12;
    result->count = n;
    result->pairs = (Pair*)(result + 1);
    SocketAddress *addresses = (SocketAddress*)(result->pairs + n);
    for (U32 i = 0; i < n; ++i) {
        SocketAddress *local = addresses + 2*i, *remote = local + 1;
        *remote = lookup->addresses[i];
        local->family = remote->family;
        int length = remote->family == 2 ? 16 : 28;
        result->pairs[i] = (Pair){{local, length}, {remote, length}, 1, 6};
    }
    result->name = (WCHAR*)(addresses + 2*n);
    for (U32 i = 0; i < chars; ++i) result->name[i] = lookup->name[i];
    lookup->count = 0;
    return 0;
}
typedef struct { U32 size, major, minor; void *functions[9]; } Routines;
_Static_assert(sizeof(Routines) == 88 && sizeof(Query) == 120, "Winsock x64 namespace ABI");
__declspec(dllexport) int NSPStartup(Guid *id, Routines *table) {
    table->size = sizeof(*table);
    table->major = 1;
    table->minor = 1;
    table->functions[0] = cleanup;
    table->functions[1] = begin;
    table->functions[2] = next;
    table->functions[3] = end;
    for (int i = 4; i < 9; ++i) table->functions[i] = unsupported;
    return 0;
}
