// x64 SSPICLI provider for the image's Schannel security package. The public
// exports of schannel.dll forward back to SSPICLI. Use its package tables,
// keeping both sides of the LSA/user context handoff in the calling process.
typedef unsigned char Byte;
typedef unsigned short W;
typedef unsigned int U;
typedef unsigned long long Size;
typedef void* Handle;
typedef struct { void* package; Size object; } SecHandle;
typedef struct { U size, type; Byte* data; } Buffer;
typedef struct { U version, count; Buffer* buffers; } Desc;
typedef struct { U flags; W version, rpc; U max_token; void *name, *comment; } Package;
typedef struct { U version; void* slot[31]; } Table;
typedef struct { W bytes, max; const W* text; } Unicode;
typedef struct { U version, state, setup; void* sid; Unicode domain, dns; U guid[4]; } Params;
typedef struct { U pid, tid, attrs, count; void* oid; } Call;
typedef struct { Size luid; U pid, tid; Byte tcb, impersonating, restricted, flags; U level; Handle token; } Client;
typedef U (*Start)(U, U*, void***, U*);
typedef U (*Callback)(Size, Size, Buffer*, Buffer*);
_Static_assert(sizeof(Package) == 32 && sizeof(Buffer) == 16 && sizeof(Desc) == 16 &&
               sizeof(Params) == 72 && sizeof(Client) == 32 && sizeof(Call) == 24, "x64 package ABI");
#define API __declspec(dllimport)
API Handle LoadLibraryExW(const W*, Handle, U);
API void* GetProcAddress(Handle, const char*);
API int InitOnceExecuteOnce(void*, int (*)(void*, void*, void**), void*, void**);
API void* LocalAlloc(U, Size);
API void* LocalFree(void*);
API int CloseHandle(Handle);
API int WideCharToMultiByte(U, U, const W*, int, char*, int, void*, void*);
API int MultiByteToWideChar(U, U, const char*, int, W*, int);
API U GetCurrentProcessId(void);
API U GetCurrentThreadId(void);
API int OpenProcessToken(Handle, U, Handle*);
API int OpenThreadToken(Handle, U, int, Handle*);
API int DuplicateTokenEx(Handle, U, void*, U, U, Handle*);
API int GetTokenInformation(Handle, U, void*, U, U*);
API int SetThreadToken(Handle*, Handle);
API int DuplicateHandle(Handle, Handle, Handle, Handle*, U, int, U);
API U TlsAlloc(void);
API void* TlsGetValue(U);
API int TlsSetValue(U, void*);

// The package reverse-resolves its context while constructing the buffer
// for SpInitUserModeContext. Our dwUpper is the original package handle.
static U active_slot = ~0u;
typedef struct Dispatch {
    SecHandle context;
    Handle thread_token;
    struct Dispatch* previous;
    int impersonated;
} Dispatch;
__declspec(dllexport) U LsaIContextToHandleNoRef(Size object, SecHandle* result) {
    if (!object || !result || active_slot == ~0u) return 0xc0000008;
    Dispatch* current = TlsGetValue(active_slot);
    if (!current || current->context.object != object) return 0xc0000008;
    *result = current->context;
    return 0;
}
static U duplicate(Handle src, Handle* dst) {
    return DuplicateHandle((Handle)-1, src, (Handle)-1, dst, 0, 0, 2) ? 0 : 0xc0000008;
}
API Handle OpenSCManagerW(const W*, const W*, U);
API Handle OpenServiceW(Handle, const W*, U);
API int CloseServiceHandle(Handle);
API int StartServiceW(Handle, U, W**);
API int QueryServiceStatusEx(Handle, U, void*, U, U*);
API U GetLastError(void);
API void Sleep(U);

enum { NOMEM = 0x80090300, INVALID = 0x80090301, UNSUPPORTED = 0x80090302,
       INTERNAL = 0x80090304, BAD_TOKEN = NOMEM + 8, SMALL = 0x80090321 };
static void **lsa, **user;
static Handle caller, module;

// In-process calls have no pending application-mode round trip. Schannel
// clears this state after capturing an explicit SCH_CREDENTIALS structure.
static U app_info(U* id, Size* a, Size* b, Buffer* data, Byte* again) {
    if (id) *id = 0;
    if (a) *a = 0;
    if (b) *b = 0;
    if (data) *data = (Buffer){0};
    if (again) *again = 0;
    return 0;
}
static U set_app(U id, Size a, Size b, Buffer* data, Byte again) {
    return id ? 0xc00000bb : 0;
}
static Callback callbacks[11];
static void* allocate(Size size) { return LocalAlloc(0x40, size); }
static U allocate_client(void* request, U size, void** data) {
    *data = allocate(size);
    return *data ? 0 : 0xc0000017;
}
static U free_client(void* request, void* data) { return LocalFree(data) ? 0xc000000d : 0; }
static void release(void* p) { LocalFree(p); }
static U free_buffer(void* p) { return LocalFree(p) ? INVALID : 0; }
static U unsupported(void) { return UNSUPPORTED; }
static U copy_client(void* request, U size, Byte* dst, const Byte* src) {
    if (size && (!dst || !src)) return 0xc000000d;
    for (U i = 0; i < size; ++i) dst[i] = src[i];
    return 0;
}
static Byte call_info(Call* call) {
    static U count;
    *call = (Call){GetCurrentProcessId(), GetCurrentThreadId(), 0x10 /* SECPKG_CALL_IN_PROC */,
                   __atomic_add_fetch(&count, 1, __ATOMIC_RELAXED), 0};
    return 1;
}
// A thread may already be impersonating. Never substitute the process
// identity for such a caller, or lose its token when Schannel reverts.
static int enter(Dispatch* call) {
    call->previous = TlsGetValue(active_slot);
    if (!OpenThreadToken((Handle)-2, 0xe, 1, &call->thread_token) && GetLastError() != 1008) return 0;
    if (TlsSetValue(active_slot, call)) return 1;
    if (call->thread_token) CloseHandle(call->thread_token);
    return 0;
}
static void leave(Dispatch* call) {
    TlsSetValue(active_slot, call->previous);
    if (call->impersonated) SetThreadToken(0, call->thread_token);
    if (call->thread_token) CloseHandle(call->thread_token);
}
static U impersonate(void) {
    Dispatch* call = TlsGetValue(active_slot);
    if (!call || !SetThreadToken(0, call->thread_token ? call->thread_token : caller)) return 0xc0000022;
    call->impersonated = 1;
    return 0;
}
static U client_info(Client* client) {
    Size stats[7];
    U size;
    Dispatch* call = active_slot == ~0u ? 0 : TlsGetValue(active_slot);
    Handle thread = call ? call->thread_token : 0;
    Handle token = thread ? thread : caller;
    if (!GetTokenInformation(token, 10, stats, sizeof(stats), &size)) return 0xc0000008;
    *client = (Client){stats[1], GetCurrentProcessId(), GetCurrentThreadId(), 0, !!thread, 0, 0, stats[3] >> 32, token};
    return 0;
}
static U register_callback(U id, Callback fn) {
    if (!id || id >= sizeof(callbacks) / sizeof(*callbacks)) return 0xc000000d;
    callbacks[id] = fn;
    return 0;
}
static U client_callback(Size id, Size a, Size b, Buffer* in, Buffer* out) {
    if (id >= sizeof(callbacks) / sizeof(*callbacks) || !callbacks[id]) return 0xc00000bb;
    // These Schannel callbacks return a buffer to the LSA heap. Select
    // in-process allocation; the remote form uses NtAllocateVirtualMemory
    // and would need marshaling before the package can call FreeLsaHeap.
    if (id == 7 || id == 9 || id == 10) b |= 8;
    return callbacks[id](a, b, in, out);
}

// Demand-start only when taking a credential, never during SSP enumeration.
static int key_service(void) {
    Handle scm = OpenSCManagerW(0, 0, 1);
    if (!scm) return 0;
    Handle service = OpenServiceW(scm, L"KeyIso", 0x14);
    CloseServiceHandle(scm);
    if (!service) return 0;
    U status[9], size;
    int ready = 0;
    if (StartServiceW(service, 0, 0) || GetLastError() == 1056) {
        for (U i = 0; i < 500 && QueryServiceStatusEx(service, 0, status, sizeof(status), &size); ++i) {
            if (status[1] != 2) { ready = status[1] == 4; break; }
            Sleep(10);
        }
    }
    CloseServiceHandle(service);
    return ready;
}
static int load_package(void* once, void* arg, void** result) {
    // Schannel releases provider handles on DLL_PROCESS_DETACH. Keep the
    // delay-loaded NCrypt runtime alive until that cleanup has completed.
    if (!LoadLibraryExW(L"ncrypt.dll", 0, 0x800)) return 0;
    module = LoadLibraryExW(L"schannel.dll", 0, 0x800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
    if (!module) return 0;
    Start start = GetProcAddress(module, "SpLsaModeInitialize");
    U version, count;
    if (!start || start(0x10000, &version, &lsa, &count) || !lsa || version != 0x40000 || count != 2) return 0;
    // Win11 26100 has two 43-slot tables differing only in SpGetInfo.
    for (U i = 0; i < 43; ++i) if (i != 10 && lsa[i] != lsa[43 + i]) return 0;
    if (!lsa[8] || !lsa[10] || !lsa[53] || !lsa[12] || !lsa[14] || !lsa[18] ||
        !lsa[20] || !lsa[21] || !lsa[24]) return 0;
    return 1;
}

// Once SpInitialize runs it holds the callback table for process lifetime.
// Do not run a partial package initialization again on a later acquisition.
static int start_package(void* once, void* arg, void** result) {
    static int ready;
    *result = &ready;
    if (!key_service()) return 0;
    Handle primary;
    if (!OpenProcessToken((Handle)-1, 10, &primary)) return 0;
    // Automatic chain validation runs under the caller's impersonation token.
    int ok = DuplicateTokenEx(primary, 0xe /* QUERY | DUPLICATE | IMPERSONATE */, 0, 2, 2, &caller);
    CloseHandle(primary);
    if (!ok) return 0;
    static void* functions[96] = {
        [5] = allocate, [6] = release, [7] = allocate_client, [8] = free_client,
        [9] = copy_client, [10] = copy_client,
        [11] = impersonate, [13] = duplicate,
        [16] = client_info, [23] = release, [24] = call_info, [35] = client_callback,
        [48] = allocate, [49] = release,
        [61] = app_info, [62] = set_app,
    };
    static Params params = {1, 0x18, 0, 0, {10, 12, L"NTEMU"}, {0, 2, L""}, {0}};
    U (*init)(Size, Params*, void**) = lsa[8];
    if (init(1, &params, functions) || init(2, &params, functions)) goto failed;
    Start start = GetProcAddress(module, "SpUserModeInitialize");
    U version, count;
    if (!start || start(0x10000, &version, &user, &count) || !user || version != 0x20000 || count != 2 ||
        !user[0] || !user[1] || !user[4] || !user[5] || !user[7] || !user[9]) goto failed;
    static void* dll[] = {allocate, release, register_callback, 0};
    U (*instance)(U, void**, void**) = user[0];
    void* extra = 0;
    if (instance(0x10000, dll, &extra)) goto failed;
    active_slot = TlsAlloc();
    if (active_slot == ~0u) goto failed;
    ready = 1;
    return 1;
failed:
    CloseHandle(caller);
    caller = 0;
    return 1; // InitOnce completed, but the package is unavailable.
}
static U packages(U* count, Package** out, int wide) {
    static void* once;
    if (!InitOnceExecuteOnce(&once, load_package, 0, 0)) return INTERNAL;
    Package* list = allocate(3 * sizeof(Package) + (wide ? 0 : 6 * 128));
    if (!list) return NOMEM;
    for (U i = 0; i < 3; ++i) {
        U (*info)(Package*) = lsa[43 * (i == 1) + 10];
        U status = info(list + i);
        if (status) { release(list); return status; }
        if (i == 2) list[i].name = L"Default TLS SSP";
        if (!wide) {
            char* name = (char*)(list + 3) + i * 256;
            if (!WideCharToMultiByte(0, 0, list[i].name, -1, name, 128, 0, 0) ||
                !WideCharToMultiByte(0, 0, list[i].comment, -1, name + 128, 128, 0, 0)) {
                release(list);
                return INTERNAL;
            }
            list[i].name = name;
            list[i].comment = name + 128;
        }
    }
    *out = list;
    *count = 3;
    return 0;
}
static U enum_w(U* n, Package** p) { return packages(n, p, 1); }
static U enum_a(U* n, Package** p) { return packages(n, p, 0); }
static U acquire(void* principal, void* name, U use, void* id, const U* auth, void* key,
                 void* arg, SecHandle* cred, Size* expiry) {
    static void* once;
    if (use != 2 || principal || id || key || !cred) return UNSUPPORTED;
    if (auth && ((auth[0] != 4 && auth[0] != 5) || auth[1])) return UNSUPPORTED;
    void* ready;
    if (!InitOnceExecuteOnce(&once, start_package, 0, &ready) || !*(int*)ready) return INTERNAL;
    U (*get)(Unicode*, U, void*, const U*, void*, void*, Size*, Size*) = lsa[12];
    Size object = 0, time;
    Dispatch call = {0};
    if (!enter(&call)) return INTERNAL;
    U status = get(0, use, 0, auth, 0, 0, &object, expiry ? expiry : &time);
    leave(&call);
    if (!status) *cred = (SecHandle){lsa, object};
    return status;
}
static U free_cred(SecHandle* cred) {
    if (!cred || !cred->object) return INVALID;
    U (*drop)(Size) = lsa[14];
    U status = drop(cred->object);
    if (!status) cred->object = 0;
    return status;
}
static U destroy(SecHandle* ctx) {
    if (!ctx || !ctx->object) return INVALID;
    U (*unmap)(Size) = user[9], (*drop)(Size) = lsa[20];
    unmap(ctx->object);
    U status = drop(ctx->object);
    if (!status) ctx->object = 0;
    return status;
}
static U init_w(SecHandle* cred, SecHandle* old, const W* name, U flags, U reserved, U rep,
                Desc* in, U reserved2, SecHandle* ctx, Desc* out, U* attrs, Size* expiry) {
    if (!ctx || !out || (!old && !cred)) return INVALID;
    U len = 0;
    if (name) while (name[len]) if (++len > 32766) return BAD_TOKEN;
    Unicode target = {len * 2, len * 2 + 2, name};
    U (*begin)(Size, Size, Unicode*, U, U, Desc*, Size*, Desc*, U*, Size*, Byte*, Buffer*) = lsa[18];
    Size object = old ? old->object : 0, time;
    Byte mapped = 0;
    Buffer packed = {0};
    Desc empty = {0};
    U returned = 0;
    Dispatch call = {.context = {lsa, object}};
    if (!enter(&call)) return INTERNAL;
    U status = begin(cred ? cred->object : 0, object, name ? &target : 0, flags, rep,
                     in ? in : &empty, &object, out, &returned, expiry ? expiry : &time, &mapped, &packed);
    if (attrs) *attrs = returned;
    leave(&call);
    // The LSA marshaler tags newly returned MISSING and EXTRA buffers.
    if (in) for (U i = 0; i < in->count; ++i) {
        Buffer* b = in->buffers + i;
        if (b->type == 0x40000004 || b->type == 0x40000005) b->type &= ~0x40000000u;
    }
    if ((int)status >= 0) {
        *ctx = (SecHandle){lsa, object};
        if (mapped) {
            U (*map)(Size, Buffer*) = user[1];
            U error = map(object, &packed);
            if (error) { if (!old) destroy(ctx); return error; }
        }
    }
    return status;
}
static U init_a(SecHandle* cred, SecHandle* old, const char* name, U flags, U reserved, U rep,
                Desc* in, U reserved2, SecHandle* ctx, Desc* out, U* attrs, Size* expiry) {
    W target[1024];
    if (name && !MultiByteToWideChar(0, 0, name, -1, target, 1024)) return BAD_TOKEN;
    return init_w(cred, old, name ? target : 0, flags, reserved, rep, in, reserved2, ctx, out, attrs, expiry);
}
static U control(SecHandle* ctx, Desc* in) {
    U (*apply)(Size, Desc*) = lsa[21];
    if (!ctx || !ctx->object || !in) return INVALID;
    return apply(ctx->object, in);
}
static U query_ex(SecHandle* ctx, U attr, void* result, U size) {
    U need;
    switch (attr) {
        case 4: need = 20; break;
        case 35: need = 264; break;
        case 0x53: need = sizeof(void*); break;
        case 0x5a: need = 28; break;
        case 0x64: need = 680; break;
        default: return UNSUPPORTED;
    }
    if (!ctx || !ctx->object || !result) return INVALID;
    if (size < need) return SMALL;
    U (*query_user)(Size, U, void*) = user[7], (*query_lsa)(Size, U, void*) = lsa[24];
    U status = query_user(ctx->object, attr, result);
    return status == UNSUPPORTED || status == INVALID ? query_lsa(ctx->object, attr, result) : status;
}
static U query(SecHandle* h, U attr, void* result) { return query_ex(h, attr, result, ~0u); }
static U encrypt(SecHandle* ctx, U qop, Desc* desc, U sequence) {
    U (*seal)(Size, U, Desc*, U) = user[4];
    return seal(ctx->object, qop, desc, sequence);
}
static U decrypt(SecHandle* ctx, Desc* desc, U sequence, U* qop) {
    U (*unseal)(Size, Desc*, U, U*) = user[5];
    return unseal(ctx->object, desc, sequence, qop);
}
#define TABLE(enumerate, init) {5, {enumerate, unsupported, acquire, free_cred, 0, init, unsupported, \
    unsupported, destroy, control, query, unsupported, unsupported, unsupported, unsupported, free_buffer, \
    unsupported, encrypt, decrypt, unsupported, unsupported, unsupported, 0, unsupported, encrypt, decrypt, \
    unsupported, unsupported, unsupported, query_ex, unsupported}}
static Table ansi = TABLE(enum_a, init_a), unicode = TABLE(enum_w, init_w);
__declspec(dllexport) Table* InitSecurityInterfaceW(void) { return &unicode; }
__declspec(dllexport) Table* InitSecurityInterfaceA(void) { return &ansi; }
