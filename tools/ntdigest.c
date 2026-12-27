// Outbound HTTP Digest SSP for WebIO and WinINet. Explicit identities only;
// no logon sessions, ambient credentials, SASL or server-side authentication.
typedef unsigned int U;
typedef unsigned short W;
typedef unsigned long long Size;
typedef struct { void* package; void* object; } SecHandle;
typedef struct { U size, type; char* data; } Buffer;
typedef struct { U version, count; Buffer* buffers; } Desc;
typedef struct { U flags; W version, rpc; U max_token; void *name, *comment; } Package;
typedef struct { U version; void *slot[31]; } Table;
#define IMPORT __declspec(dllimport)
IMPORT void* LocalAlloc(U, Size);
IMPORT void* LocalFree(void*);
IMPORT void* GetModuleHandleW(const W*);
IMPORT void* GetProcAddress(void*, const char*);
IMPORT int BCryptHash(void*, void*, U, const void*, U, void*, U);
IMPORT int BCryptGenRandom(void*, void*, U, U);

enum { NOMEM = 0x80090300, INVALID = 0x80090301, UNSUPPORTED = 0x80090302,
       INTERNAL = 0x80090304, BAD_TOKEN = NOMEM + 8, NO_CREDS = 0x8009030e, SMALL = 0x80090321 };
static U unsupported(void) { return UNSUPPORTED; }
static U release(void* p) { return LocalFree(p) ? INVALID : 0; }
static U packages(U* count, Package** out, int wide) {
    Package* p = LocalAlloc(0x40, sizeof(*p));
    if (!p) return NOMEM;
    p->flags = 0x10; // connection-oriented
    p->version = 1;
    p->rpc = 21;
    p->max_token = 8192;
    p->name = p->comment = wide ? (void*)L"WDigest" : (void*)"WDigest";
    *count = 1;
    *out = p;
    return 0;
}
static U enum_a(U* n, Package** p) { return packages(n, p, 0); }
static U enum_w(U* n, Package** p) { return packages(n, p, 1); }

static void wipe(void* data, U size) {
    volatile char* p = data;
    while (size--) *p++ = 0;
}
// Limit this provider to the common ASCII subset of the HTTP charsets.
static int narrow(char* dest, U capacity, const W* src) {
    if (!src) return 0;
    while (*src) {
        if (--capacity == 0 || *src < 32 || *src > 126) return 0;
        *dest++ = (char)*src++;
    }
    *dest = 0;
    return 1;
}
typedef struct { char user[256], password[512]; } Identity;
static U acquire(void* principal, void* name, U use, void* id, void* auth, void* key,
                 void* arg, SecHandle* cred, Size* expiry) {
    if (use != 2 || key || !cred || !auth) return NO_CREDS;
    void* dll = GetModuleHandleW(L"sspicli.dll");
    U (*strings)(void*, W**, W**, W**) = GetProcAddress(dll, "SspiEncodeAuthIdentityAsStrings");
    void (*dispose)(void*) = GetProcAddress(dll, "SspiLocalFree");
    if (!strings || !dispose) return UNSUPPORTED;
    W *user = 0, *domain = 0, *password = 0;
    U status = strings(auth, &user, &domain, &password);
    if (status) return status;
    Identity* identity = LocalAlloc(0x40, sizeof(*identity));
    if (!identity) status = NOMEM;
    else if (!narrow(identity->user, sizeof(identity->user), user) || !identity->user[0] ||
             !narrow(identity->password, sizeof(identity->password), password) || (domain && *domain)) {
        wipe(identity, sizeof(*identity));
        release(identity);
        status = NO_CREDS;
    } else {
        *cred = (SecHandle){&acquire, identity};
        if (expiry) *expiry = 0x7fffffffffffffffULL;
    }
    if (user) dispose(user);
    if (domain) dispose(domain);
    if (password) {
        for (volatile W* p = password; *p; ++p) *p = 0;
        dispose(password);
    }
    return status;
}
static U free_cred(SecHandle* cred) {
    if (!cred || !cred->object) return INVALID;
    wipe(cred->object, sizeof(Identity));
    U status = release(cred->object);
    cred->object = 0;
    return status;
}
static U destroy(SecHandle* ctx) {
    if (!ctx || ctx->object != &destroy) return INVALID;
    ctx->object = 0;
    return 0;
}

static int same(const char* a, const char* b) {
    while (*a && *b) {
        char x = *a++, y = *b++;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
    }
    return *a == *b;
}
static char* skip(char* p) {
    while (*p == ' ' || *p == '\t') ++p;
    return p;
}
typedef struct { char *realm, *nonce, *opaque, *algorithm, *qop; } Challenge;
static int parse(char* p, Challenge* c) {
    p = skip(p);
    while (*p) {
        char* key = p;
        while (*p && *p != '=' && *p != ' ' && *p != '\t') ++p;
        char* end = p;
        p = skip(p);
        if (*p != '=') {
            *end = 0;
            if (!same(key, "Digest")) return 0;
            continue;
        }
        *end = 0;
        p = skip(p + 1);
        char* value = p;
        if (*p == '"') {
            value = ++p;
            while (*p && *p != '"') ++p;
            if (!*p) return 0;
            *p++ = 0;
            p = skip(p);
            if (*p && *p != ',') return 0;
            if (*p) ++p;
        } else {
            while (*p && *p != ',') ++p;
            if (*p) *p++ = 0;
        }
        char** slot = same(key, "realm") ? &c->realm : same(key, "nonce") ? &c->nonce :
                      same(key, "opaque") ? &c->opaque : same(key, "algorithm") ? &c->algorithm :
                      same(key, "qop") ? &c->qop : 0;
        if (slot) {
            if (*slot) return 0;
            *slot = value;
        }
        p = skip(p);
    }
    return c->realm && c->nonce && *c->nonce && c->qop && same(c->qop, "auth");
}
static void hex(char* dest, unsigned char* src, U n) {
    const char* digits = "0123456789abcdef";
    while (n--) {
        *dest++ = digits[*src >> 4];
        *dest++ = digits[*src++ & 15];
    }
    *dest = 0;
}
typedef struct {
    Challenge challenge;
    char token[8192], method[64], uri[4096], text[8192];
    U used;
} Work;
static int join(Work* w, const char* parts[]) {
    w->used = 0;
    for (U i = 0; parts[i]; ++i) {
        for (const char* p = parts[i]; *p; ++p) {
            if (w->used == sizeof(w->text)) return 0;
            w->text[w->used++] = *p;
        }
    }
    return 1;
}
static int hash(Work* w, U bytes, char* dest, const char* parts[]) {
    unsigned char result[32];
    // CNG pseudo-handles: BCRYPT_MD5_ALG_HANDLE / BCRYPT_SHA256_ALG_HANDLE.
    if (!join(w, parts) || BCryptHash((void*)(bytes == 16 ? 0x21ULL : 0x41ULL), 0, 0,
                                     w->text, w->used, result, bytes)) return 0;
    hex(dest, result, bytes);
    wipe(result, sizeof(result));
    return 1;
}
static int safe(const char* s) {
    for (; *s; ++s) if (*s < 32 || *s > 126 || *s == '"' || *s == '\\') return 0;
    return 1;
}
static U response(Work* w, Identity* id, Buffer* out, U flags) {
    Challenge* c = &w->challenge;
    if (!parse(w->token, c) || !safe(id->user) || !safe(c->realm) || !safe(c->nonce) ||
        (c->opaque && !safe(c->opaque)) || !safe(w->uri) || !safe(w->method)) return BAD_TOKEN;
    U n = !c->algorithm || same(c->algorithm, "MD5") ? 16 : same(c->algorithm, "SHA-256") ? 32 : 0;
    if (!n) return UNSUPPORTED;
    unsigned char random[16];
    if (BCryptGenRandom(0, random, sizeof(random), 2)) return INTERNAL;
    char cnonce[33], a1[65], a2[65], digest[65];
    hex(cnonce, random, sizeof(random));
    if (!hash(w, n, a1, (const char*[]){id->user, ":", c->realm, ":", id->password, 0})) return INTERNAL;
    int ok = hash(w, n, a2, (const char*[]){w->method, ":", w->uri, 0}) &&
             hash(w, n, digest, (const char*[]){a1, ":", c->nonce, ":00000001:", cnonce, ":auth:", a2, 0});
    wipe(a1, sizeof(a1));
    if (!ok) return INTERNAL;
    if (!join(w, (const char*[]){"username=\"", id->user, "\", realm=\"", c->realm, "\", nonce=\"", c->nonce,
        "\", uri=\"", w->uri, "\", algorithm=", n == 16 ? "MD5" : "SHA-256", ", qop=auth, nc=00000001, cnonce=\"",
        cnonce, "\", response=\"", digest, "\"", c->opaque ? ", opaque=\"" : "", c->opaque ? c->opaque : "",
        c->opaque ? "\"" : "", 0})) return SMALL;
    if (flags & 0x100) {
        out->data = LocalAlloc(0, w->used);
        if (!out->data) return NOMEM;
    } else if (!out->data || out->size < w->used) return SMALL;
    for (U i = 0; i < w->used; ++i) out->data[i] = w->text[i];
    out->size = w->used;
    return 0;
}
static int field(char* dest, U cap, Buffer b) {
    if (!b.data || !b.size || b.size >= cap) return 0;
    if (!b.data[b.size - 1]) --b.size;
    for (U i = 0; i < b.size; ++i) {
        if (!b.data[i]) return 0;
        dest[i] = b.data[i];
    }
    return b.size != 0;
}
static U init(SecHandle* cred, SecHandle* old, void* target, U flags, U reserved, U rep, Desc* in,
              U reserved2, SecHandle* ctx, Desc* out, U* attrs, Size* expiry, int wide) {
    if (!cred || !cred->object || old || !ctx || !target || !(flags & 0x10000000)) return UNSUPPORTED;
    if (!in || in->count < 2 || !in->buffers || in->buffers[0].type != 2 || in->buffers[1].type != 3 ||
        !out || !out->count || !out->buffers || out->buffers[0].type != 2) return BAD_TOKEN;
    Work* w = LocalAlloc(0x40, sizeof(*w));
    if (!w) return NOMEM;
    U status = BAD_TOKEN;
    U i = 0;
    if (wide) i = narrow(w->uri, sizeof(w->uri), target);
    else {
        char* p = target;
        while (i < sizeof(w->uri) && p[i]) { w->uri[i] = p[i]; ++i; }
        if (i == sizeof(w->uri)) i = 0;
    }
    if (i && field(w->token, sizeof(w->token), in->buffers[0]) && field(w->method, sizeof(w->method), in->buffers[1]))
        status = response(w, cred->object, out->buffers, flags);
    wipe(w, sizeof(*w));
    release(w);
    if (!status) {
        *ctx = (SecHandle){&acquire, &destroy};
        if (attrs) *attrs = flags & 0x100;
        if (expiry) *expiry = 0x7fffffffffffffffULL;
    }
    return status;
}
#define INIT(name, wide) static U name(SecHandle* c, SecHandle* old, void* host, U f, U r, U rep, Desc* in, \
    U r2, SecHandle* h, Desc* out, U* attrs, Size* expiry) { \
    return init(c, old, host, f, r, rep, in, r2, h, out, attrs, expiry, wide); }
INIT(init_a, 0)
INIT(init_w, 1)
#define TABLE(enumerate, start) {1, {enumerate, unsupported, acquire, free_cred, 0, start, unsupported, \
    unsupported, destroy, unsupported, unsupported, unsupported, unsupported, unsupported, unsupported, release, \
    unsupported, unsupported, unsupported, unsupported, unsupported, unsupported, 0, unsupported, unsupported, unsupported}}
static Table ansi = TABLE(enum_a, init_a), unicode = TABLE(enum_w, init_w);
__declspec(dllexport) Table* InitSecurityInterfaceW(void) { return &unicode; }
__declspec(dllexport) Table* InitSecurityInterfaceA(void) { return &ansi; }
