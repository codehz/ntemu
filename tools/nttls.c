// x64 user-mode SSPI stream provider. Windows SSPI owns package dispatch;
// each security context owns one NT file and its associated TLS state.
typedef unsigned char Byte;
typedef unsigned short W;
typedef unsigned int U;
typedef unsigned long long Size;
typedef void* Handle;
// SspiCli caches dwLower per package. Only dwUpper is per handle.
typedef struct { void* package; void* object; } SecHandle;
typedef struct { U size, type; Byte* data; } Buffer;
typedef struct { U version, count; Buffer* buffers; } Desc;
typedef struct { U flags; W version, rpc; U max_token; void *name, *comment; } Package;
typedef struct { U version; void *slot[31]; } Table;
// SSPI permits one encrypt and one decrypt concurrently. The device lock
// ends before the caller scatters the result into its SecBuffers.
typedef struct { U status; Byte payload[18437]; } Record;
typedef struct { Handle file; U closing, status; Byte payload[65536]; Record tx, rx; } Context;
_Static_assert(sizeof(Package) == 32 && sizeof(Buffer) == 16 && sizeof(Desc) == 16, "SSPI ABI");
#define IMPORT __declspec(dllimport)
IMPORT void* LocalAlloc(U, Size);
IMPORT void* LocalFree(void*);
IMPORT Handle CreateFileW(const W*, U, U, void*, U, U, Handle);
IMPORT int CloseHandle(Handle);
IMPORT int DeviceIoControl(Handle, U, void*, U, void*, U, U*, void*);
IMPORT int WideCharToMultiByte(U, U, const W*, int, char*, int, void*, void*);
IMPORT Handle CertOpenStore(const char*, U, Size, U, const void*);
IMPORT int CertAddEncodedCertificateToStore(Handle, U, const Byte*, U, U, void**);
IMPORT int CertCloseStore(Handle, U);
IMPORT int CertFreeCertificateContext(void*);

enum { NOMEM = 0x80090300, INVALID = 0x80090301, UNSUPPORTED = 0x80090302,
       INTERNAL = 0x80090304, BAD_TOKEN = NOMEM + 8, INCOMPLETE = 0x80090318,
       SMALL = 0x80090321, CONTINUE = 0x90312, CLOSED = 0x90317 };
enum { EMPTY, DATA, TOKEN, MISSING = 4, EXTRA, TRAILER, HEADER };
enum { START = 0x222000, STEP = 0x222004, SEAL = 0x222008, OPEN = 0x22200c,
       SHUTDOWN = 0x222010, CERT = 0x222014, OFFER = 0x222018, SELECTED = 0x22201c,
       CONNECTION = 0x222020, CIPHER = 0x222024, CHAIN = 0x222028 };
static void copy(Byte* dst, const Byte* src, U n) {
    for (U i = 0; i < n; ++i) dst[i] = src[i];
}
static U release(void* ptr) { return LocalFree(ptr) ? INVALID : 0; }
static U unsupported(void) { return UNSUPPORTED; }

// WinINet requests Default TLS SSP, WebIO uses UNISP and curl uses Schannel.
static U packages(U* count, Package** out, int wide) {
    static const char* const names[] = {"Microsoft Unified Security Protocol Provider", "Schannel", "Default TLS SSP"};
    static const W* const names_w[] = {L"Microsoft Unified Security Protocol Provider", L"Schannel", L"Default TLS SSP"};
    const U n = sizeof(names) / sizeof(names[0]);
    Package* p = LocalAlloc(0x40, n * sizeof(Package));
    if (!p) return NOMEM;
    for (U i = 0; i < n; ++i) {
        p[i].flags = 0x413; // integrity, privacy, connection, stream
        p[i].version = 1;
        p[i].rpc = 14;
        p[i].max_token = 65536;
        p[i].name = wide ? (void*)names_w[i] : (void*)names[i];
        p[i].comment = wide ? (void*)L"ntemu TLS client" : (void*)"ntemu TLS client";
    }
    *count = n;
    *out = p;
    return 0;
}
static U enum_w(U* n, Package** p) { return packages(n, p, 1); }
static U enum_a(U* n, Package** p) { return packages(n, p, 0); }
static U acquire(void* principal, void* name, U use, void* id, const U* auth, void* key,
                 void* arg, SecHandle* cred, Size* expiry) {
    if (use != 2 || key || !cred) return UNSUPPORTED;
    // No client certificates or custom credential stores.
    if (auth && ((auth[0] != 4 && auth[0] != 5) || auth[1])) return UNSUPPORTED;
    *cred = (SecHandle){&acquire, &acquire};
    if (expiry) *expiry = 0x7fffffffffffffffULL;
    return 0;
}
static U free_cred(SecHandle* cred) {
    if (!cred || cred->object != &acquire) return INVALID;
    cred->object = 0;
    return 0;
}
static U destroy(SecHandle* handle) {
    if (!handle || !handle->object) return INVALID;
    Context* ctx = handle->object;
    handle->object = 0;
    CloseHandle(ctx->file);
    return release(ctx);
}
static U request(Context* ctx, U code, void* input, U len, U* bytes) {
    U done = 0;
    *bytes = 0;
    Record* record = code == SEAL ? &ctx->tx : code == OPEN ? &ctx->rx : 0;
    U* status = record ? &record->status : &ctx->status;
    U capacity = record ? sizeof(record->payload) : sizeof(ctx->payload);
    if (!DeviceIoControl(ctx->file, code, input, len, status, capacity + 4, &done, 0) || done < 4)
        return INTERNAL;
    *bytes = done - 4;
    return *status;
}
static Buffer* find(Desc* desc, U type) {
    if (desc) for (U i = 0; i < desc->count; ++i)
        if (desc->buffers[i].type == type) return desc->buffers + i;
    return 0;
}
// Consume exactly one TLS record; the caller retains incomplete and extra bytes.
static U record(Desc* desc, Buffer* b, U* length) {
    if (!b || !b->data) return BAD_TOKEN;
    *length = b->size < 5 ? 5 : 5 + b->data[3] * 256u + b->data[4];
    if (b->size >= *length) return 0;
    Buffer* missing = find(desc, EMPTY);
    if (missing) *missing = (Buffer){*length - b->size, MISSING, 0};
    return INCOMPLETE;
}
// SEC_APPLICATION_PROTOCOLS may contain several packed extension lists.
// WebIO offers ALPN followed by a legacy NPN list, not a single vector.
static U offer(Context* ctx, Buffer* protocols) {
    const Byte* p = protocols->data;
    U left = protocols->size;
    U total;
    if (!p || left < 4) return BAD_TOKEN;
    copy((Byte*)&total, p, sizeof(total));
    if (total != left - 4) return BAD_TOKEN;
    p += 4;
    left -= 4;
    Byte* alpn = 0;
    U size = 0;
    while (left) {
        if (left < 6) return BAD_TOKEN;
        // A preceding variable-length list can leave both fields unaligned.
        U kind;
        W len;
        copy((Byte*)&kind, p, sizeof(kind));
        copy((Byte*)&len, p + 4, sizeof(len));
        if (len > left - 6) return BAD_TOKEN;
        if (kind == 2) {
            if (alpn || !len) return BAD_TOKEN;
            alpn = (Byte*)p + 6;
            size = len;
            for (U pos = 0; pos < size;) {
                U id_size = alpn[pos++];
                if (!id_size || id_size > size - pos) return BAD_TOKEN;
                pos += id_size;
            }
        }
        p += len + 6;
        left -= len + 6;
    }
    U done;
    return alpn ? request(ctx, OFFER, alpn, size, &done) : 0;
}
static U initialize(SecHandle* cred, SecHandle* old, void* target, U flags, U reserved, U rep,
                    Desc* in, U reserved2, SecHandle* handle, Desc* out, U* attrs, Size* expiry, int wide) {
    Buffer* token = find(out, TOKEN);
    if (!token && (flags & 0x100)) {
        token = find(out, EMPTY);
        if (token) token->type = TOKEN;
    }
    if (!token || !handle) return SMALL;
    U capacity = token->size;
    token->size = 0;
    if (flags & 0x100) token->data = 0;
    U n = 0, status;
    Context* ctx;
    if (!old) {
        if (!cred || cred->object != &acquire || !target) return INVALID;
        char dns[1024];
        if (wide) {
            int size = WideCharToMultiByte(65001, 0x80, target, -1, dns, sizeof(dns), 0, 0);
            if (size <= 1) return INVALID;
            n = size - 1;
        } else {
            while (n < sizeof(dns) && ((char*)target)[n]) { dns[n] = ((char*)target)[n]; ++n; }
            if (!n || n == sizeof(dns)) return BAD_TOKEN;
        }
        ctx = LocalAlloc(0x40, sizeof(*ctx));
        if (!ctx) return NOMEM;
        ctx->file = CreateFileW(L"\\\\?\\GLOBALROOT\\Device\\NtemuTls", 0, 3, 0, 3, 0, 0);
        if (ctx->file == (Handle)-1) { release(ctx); return INTERNAL; }
        *handle = (SecHandle){&acquire, ctx};
        status = request(ctx, START, dns, n, &n);
        Buffer* protocols = find(in, 18); // SECBUFFER_APPLICATION_PROTOCOLS
        if (!status && protocols) status = offer(ctx, protocols);
        if (!status) status = request(ctx, STEP, 0, 0, &n);
    } else {
        ctx = old->object;
        if (!ctx) return INVALID;
        *handle = *old;
        if (ctx->closing) status = request(ctx, SHUTDOWN, 0, 0, &n);
        else {
            Buffer* b = find(in, TOKEN);
            U len;
            status = record(in, b, &len);
            if (status) return status;
            status = request(ctx, STEP, b->data, len, &n);
            if (len < b->size) {
                Buffer* extra = find(in, EMPTY);
                if (extra) *extra = (Buffer){b->size - len, EXTRA, b->data + len};
            }
        }
    }
    if ((int)status >= 0 && n) {
        if (flags & 0x100) {
            token->data = LocalAlloc(0, n);
            if (!token->data) status = NOMEM;
        } else if (!token->data || capacity < n) status = SMALL;
        if ((int)status >= 0) {
            copy(token->data, ctx->payload, n);
            token->size = n;
        }
    }
    if (!old && (int)status < 0) destroy(handle);
    // No implicit credentials: honor ISC_REQ_USE_SUPPLIED_CREDS alongside
    // stream, integrity, confidentiality, sequence and replay protection.
    if (attrs) *attrs = flags & (0x80 | 0x100 | 0x8000 | 0x10000 | 0x1c);
    if (expiry) *expiry = 0x7fffffffffffffffULL;
    return status;
}
#define INIT(name, wide) static U name(SecHandle* c, SecHandle* old, void* host, U f, U r, U rep, Desc* in, \
    U r2, SecHandle* h, Desc* out, U* attrs, Size* expiry) { \
    return initialize(c, old, host, f, r, rep, in, r2, h, out, attrs, expiry, wide); }
INIT(init_w, 1)
INIT(init_a, 0)
static U control(SecHandle* h, Desc* in) {
    Buffer* b = find(in, TOKEN);
    if (!b || b->size != 4 || !b->data || *(U*)b->data != 1) return UNSUPPORTED;
    ((Context*)h->object)->closing = 1;
    return 0;
}
// Keep the peer's intermediate certificates in the returned context's
// memory store. The caller owns the leaf; this store grants no trust.
static U peer_context(Context* ctx, void** result) {
    U n, status = request(ctx, CERT, 0, 0, &n);
    if (status) return status;
    // WinHTTP retains the chain beyond TLS teardown, including on aborted reads.
    // CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG keeps its backing store alive.
    Handle store = CertOpenStore((const char*)2, 0, 0, 4, 0); // CERT_STORE_PROV_MEMORY
    if (!store) return INTERNAL;
    void* leaf = 0;
    if (!CertAddEncodedCertificateToStore(store, 1, ctx->payload, n, 4, &leaf)) status = INTERNAL;
    for (U i = 1; !status; ++i) {
        status = request(ctx, CHAIN, &i, sizeof(i), &n);
        if (status || !n) break;
        if (!CertAddEncodedCertificateToStore(store, 1, ctx->payload, n, 4, 0)) status = INTERNAL;
    }
    CertCloseStore(store, 0);
    if (status && leaf) CertFreeCertificateContext(leaf);
    *result = status ? 0 : leaf;
    return status;
}
static U query_ex(SecHandle* h, U attr, U* result, U size) {
    if (!h || !h->object || !result) return INVALID;
    Context* ctx = h->object;
    if (attr == 0x5a || attr == 0x64) { // CONNECTION_INFO / CIPHER_INFO
        U need = attr == 0x5a ? 28 : 680;
        if (size < need) return SMALL;
        U n, status = request(ctx, attr == 0x5a ? CONNECTION : CIPHER, 0, 0, &n);
        if (status) return status;
        if (n != need) return INTERNAL;
        copy((Byte*)result, ctx->payload, n);
        return 0;
    }
    if (attr == 35) { // SECPKG_ATTR_APPLICATION_PROTOCOL
        if (size < 264) return SMALL;
        U n, status = request(ctx, SELECTED, 0, 0, &n);
        if (status) return status;
        if (n > 255) return INTERNAL;
        result[0] = n ? 1 : 0;
        result[1] = n ? 2 : 0;
        Byte* protocol = (Byte*)(result + 2);
        protocol[0] = n;
        copy(protocol + 1, ctx->payload, n);
        return 0;
    }
    if (attr == 4) { // SECPKG_ATTR_STREAM_SIZES
        if (size < 20) return SMALL;
        result[0] = 5; result[1] = 256; result[2] = 16384; result[3] = 4; result[4] = 1;
        return 0;
    }
    if (attr == 0x53) { // SECPKG_ATTR_REMOTE_CERT_CONTEXT
        if (size < sizeof(void*)) return SMALL;
        return peer_context(ctx, (void**)result);
    }
    return UNSUPPORTED;
}
static U query(SecHandle* h, U attr, U* result) {
    return query_ex(h, attr, result, ~0u);
}
static U encrypt(SecHandle* h, U qop, Desc* desc, U sequence) {
    Context* ctx = h->object;
    Buffer *header = find(desc, HEADER), *data = find(desc, DATA), *tail = find(desc, TRAILER);
    // WinINet's SealMessage uses TOKEN/DATA/TOKEN for the same stream
    // framing that EncryptMessage labels STREAM_HEADER and STREAM_TRAILER.
    if (!header && !tail && desc && desc->count == 3 && data == desc->buffers + 1 &&
        desc->buffers[0].type == TOKEN && desc->buffers[2].type == TOKEN) {
        header = desc->buffers;
        tail = desc->buffers + 2;
    }
    if (qop || !header || !data || !tail || !header->data || !tail->data || !data->data ||
        data->size > 16384) return BAD_TOKEN;
    if (header->size < 5 || tail->size < 256) return SMALL;
    U n, status = request(ctx, SEAL, data->data, data->size, &n);
    if (status) return status;
    if (n < 5 + data->size || n > 5 + data->size + tail->size) return INTERNAL;
    header->size = 5;
    tail->size = n - data->size - 5;
    copy(header->data, ctx->tx.payload, 5);
    copy(data->data, ctx->tx.payload + 5, data->size);
    copy(tail->data, ctx->tx.payload + 5 + data->size, tail->size);
    return 0;
}
static U decrypt(SecHandle* h, Desc* desc, U sequence, U* qop) {
    Context* ctx = h->object;
    Buffer* data = find(desc, DATA);
    U len, status = record(desc, data, &len);
    if (status) return status;
    if (desc->count < 4) return SMALL;
    U n, size = data->size;
    Byte* src = data->data;
    status = request(ctx, OPEN, src, len, &n);
    if (status && status != CLOSED) return status;
    if (n > len - 5) return INTERNAL;
    if (qop) *qop = 0;
    copy(src + 5, ctx->rx.payload, n);
    desc->buffers[0] = (Buffer){5, HEADER, src};
    desc->buffers[1] = (Buffer){n, DATA, src + 5};
    desc->buffers[2] = (Buffer){len - n - 5, TRAILER, src + 5 + n};
    desc->buffers[3] = (Buffer){size - len, size > len ? EXTRA : EMPTY, src + len};
    return status;
}
#define TABLE(enumerate, init) {5, {enumerate, unsupported, acquire, free_cred, 0, init, unsupported, \
    unsupported, destroy, control, query, unsupported, unsupported, unsupported, unsupported, release, \
    unsupported, encrypt, decrypt, unsupported, unsupported, unsupported, 0, unsupported, encrypt, decrypt, \
    unsupported, unsupported, unsupported, query_ex, unsupported}}
static Table ansi = TABLE(enum_a, init_a), unicode = TABLE(enum_w, init_w);
__declspec(dllexport) Table* InitSecurityInterfaceW(void) { return &unicode; }
__declspec(dllexport) Table* InitSecurityInterfaceA(void) { return &ansi; }
