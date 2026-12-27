// Local WinNSI change subscriptions for IP Helper. Poll native NSI key arrays
// instead of requiring the Windows network store service and RPC endpoint mapper.
#define IMPORT __declspec(dllimport)
#define EXPORT __declspec(dllexport)
typedef unsigned long DWORD;
typedef unsigned long long U64;
typedef void* Handle;
IMPORT Handle GetProcessHeap(void);
IMPORT void* HeapAlloc(Handle, DWORD, U64);
IMPORT int HeapFree(Handle, DWORD, void*);
IMPORT Handle LoadLibraryA(const char*);
IMPORT int FreeLibrary(Handle);
IMPORT void* GetProcAddress(Handle, const char*);
IMPORT Handle CreateThreadpoolTimer(void (*)(Handle, void*, Handle), void*, void*);
IMPORT void SetThreadpoolTimer(Handle, const long long*, DWORD, DWORD);
IMPORT void WaitForThreadpoolTimerCallbacks(Handle, int);
IMPORT void CloseThreadpoolTimer(Handle);
IMPORT DWORD GetLastError(void);

typedef DWORD (*Enumerate)(DWORD, DWORD, const void*, DWORD, void*, DWORD, void*, DWORD,
                           void*, DWORD, void*, DWORD, DWORD*);
typedef struct { void* data; DWORD size; } Field;
typedef void (*Callback)(void*, Field*, Field*, DWORD);
typedef struct {
    Enumerate enumerate;
    DWORD module[6], table, stride, count, capacity;
    Callback callback;
    void* context;
    Handle timer;
    unsigned char* previous;
    unsigned char* current;
    int busy;
} Watch;

EXPORT Handle NsiConnectToServer(const void* remote) {
    return remote ? 0 : LoadLibraryA("nsi.dll");
}

EXPORT void NsiDisconnectFromServer(Handle server) { FreeLibrary(server); }

static void changes(Watch* w, unsigned char* from, DWORD n, unsigned char* to, DWORD m, DWORD type) {
    for (DWORD i = 0; i < n; ++i) {
        unsigned char* key = from + i * w->stride;
        DWORD j;
        for (j = 0; j < m; ++j) {
            DWORD k = 0;
            while (k < w->stride && key[k] == to[j * w->stride + k]) ++k;
            if (k == w->stride) break;
        }
        if (j == m) {
            Field field = {key, w->stride}, value = {0};
            w->callback(w->context, &field, &value, type);
        }
    }
}

static DWORD snapshot(Watch* w) {
    DWORD count = w->capacity;
    DWORD rc = w->enumerate(1, 0, w->module, w->table, w->current, w->stride, 0, 0, 0, 0, 0, 0, &count);
    if (rc == 234) { // ERROR_MORE_DATA
        DWORD capacity = w->capacity * 2;
        if (capacity > 1048576) return 8;
        unsigned char* data = HeapAlloc(GetProcessHeap(), 0, 2ull * capacity * w->stride);
        if (!data) return 8;
        for (DWORD i = 0; i < w->count * w->stride; ++i) data[i] = w->previous[i];
        HeapFree(GetProcessHeap(), 0, w->previous < w->current ? w->previous : w->current);
        w->previous = data;
        w->current = data + capacity * w->stride;
        w->capacity = capacity;
        return snapshot(w);
    }
    if (rc) return rc;
    if (w->timer) {
        changes(w, w->previous, w->count, w->current, count, 2);
        changes(w, w->current, count, w->previous, w->count, 1);
    }
    unsigned char* old = w->previous;
    w->previous = w->current;
    w->current = old;
    w->count = count;
    return 0;
}

static void poll_keys(Handle instance, void* context, Handle timer) {
    Watch* w = context;
    if (__atomic_exchange_n(&w->busy, 1, __ATOMIC_ACQUIRE)) return;
    snapshot(w);
    __atomic_store_n(&w->busy, 0, __ATOMIC_RELEASE);
}

static void release(Watch* w) {
    if (w->previous) HeapFree(GetProcessHeap(), 0, w->previous < w->current ? w->previous : w->current);
    HeapFree(GetProcessHeap(), 0, w);
}

EXPORT DWORD NsiRpcRegisterChangeNotification(Handle server, const DWORD* module, DWORD table,
                                             Callback callback, unsigned char initial, void* context, Watch** out) {
    if (!server || !module || !callback || !out) return 87;
    if ((module[2] != 0xeb004a00 && module[2] != 0xeb004a01) || (table != 7 && table != 10)) return 50;
    Enumerate enumerate = (Enumerate)GetProcAddress(server, "NsiEnumerateObjectsAllParameters");
    if (!enumerate) return GetLastError();
    Watch* w = HeapAlloc(GetProcessHeap(), 8, sizeof(Watch));
    if (!w) return 8;
    w->enumerate = enumerate;
    for (int i = 0; i < 6; ++i) w->module[i] = module[i];
    w->table = table;
    w->stride = table == 7 ? 8 : module[2] == 0xeb004a00 ? 16 : 24;
    w->callback = callback;
    w->context = context;
    w->capacity = 16;
    w->previous = HeapAlloc(GetProcessHeap(), 0, 2 * w->capacity * w->stride);
    if (!w->previous) { release(w); return 8; }
    w->current = w->previous + w->capacity * w->stride;
    DWORD rc = snapshot(w);
    if (!rc) {
        w->timer = CreateThreadpoolTimer(poll_keys, w, 0);
        if (!w->timer) rc = GetLastError();
    }
    if (rc) { release(w); return rc; }
    if (initial) {
        Field key = {0}, value = {0};
        callback(context, &key, &value, 3);
    }
    long long due = -10000000;
    SetThreadpoolTimer(w->timer, &due, 1000, 0);
    *out = w;
    return 0;
}

EXPORT DWORD NsiRpcDeregisterChangeNotification(Handle server, const DWORD* module, DWORD table, Watch* w) {
    if (!server || !w) return 87;
    SetThreadpoolTimer(w->timer, 0, 0, 0);
    WaitForThreadpoolTimerCallbacks(w->timer, 1);
    CloseThreadpoolTimer(w->timer);
    release(w);
    return 0;
}
