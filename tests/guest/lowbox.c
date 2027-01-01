#include "win.h"

typedef struct { WORD len, cap; WORD* buf; } Unicode;
typedef struct { DWORD size; HANDLE root; Unicode* name; DWORD flags; void *sd, *qos; } Attr;
#define NT __declspec(dllimport) DWORD
NT NtOpenProcessTokenEx(HANDLE, DWORD, DWORD, HANDLE*);
NT NtDuplicateToken(HANDLE, DWORD, void*, BOOL, DWORD, HANDLE*);
NT NtSetInformationToken(HANDLE, DWORD, void*, DWORD);
NT NtQueryInformationToken(HANDLE, DWORD, void*, DWORD, DWORD*);
NT NtAccessCheck(void*, HANDLE, DWORD, DWORD*, void*, DWORD*, DWORD*, DWORD*);
NT NtCreateDirectoryObject(HANDLE*, DWORD, Attr*);
NT NtOpenDirectoryObject(HANDLE*, DWORD, Attr*);
NT NtCreateSymbolicLinkObject(HANDLE*, DWORD, Attr*, Unicode*);
NT NtCreateFile(HANDLE*, DWORD, Attr*, ULONG_PTR*, void*, DWORD, DWORD, DWORD, DWORD, void*, DWORD);
#define API __declspec(dllimport)
API BOOL CreateRestrictedToken(HANDLE, DWORD, DWORD, void*, DWORD, void*, DWORD, void*, HANDLE*);

#define CHECK(x) do { if (!(x)) test_fail("lowbox failed\n", __LINE__); } while (0)
#define STR(s) {sizeof(s)-2, sizeof(s), s}
#define OA(root, s) {sizeof(Attr), root, &(Unicode)STR(s), 0, 0, 0}
#define PKG L"S-1-15-2-11-22-33-44-55-66-77"
#define ROOT L"\\Sessions\\1\\AppContainerNamedObjects\\" PKG

typedef struct { DWORD* sid; DWORD attributes; } SidAttr;
typedef DWORD (*CreateLowBox)(HANDLE*, HANDLE, DWORD, void*, DWORD*, DWORD, SidAttr*, DWORD, HANDLE*);
static DWORD query32(HANDLE token, DWORD cls);
typedef DWORD (*CreateUser)(HANDLE*, HANDLE*, DWORD, DWORD, void*, void*, DWORD, DWORD, void*, void*, void*);

static void check_policy(HANDLE token) {
    CreateUser create = (CreateUser)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateUserProcess");
    CHECK(create);
    // Stop after attribute capture, at lookup of a deliberately absent image.
    ULONG_PTR pp[32] = {sizeof(pp), 1};
    Unicode image = STR(L"C:\\Windows\\ntemu-lowbox-missing.exe");
    *(Unicode*)&pp[12] = image;
    DWORD policy = 1;
    ULONG_PTR list[] = {9 * 8, 0x20015, 4, (ULONG_PTR)&policy, 0, 0x60002, 8, (ULONG_PTR)token, 0};
    HANDLE process, thread;
#define LAUNCH() create(&process, &thread, 0, 0, 0, 0, 0, 0, pp, 0, list)
    CHECK(LAUNCH() == 0xc0000034);
    CHECK(query32(token, 46) == 0);
    policy = 2;
    CHECK(LAUNCH() == 0xc0000034);
    policy = 0xffffffffu;
    CHECK(LAUNCH() == 0xc0000034);
    policy = 0;
    CHECK(LAUNCH() == 0xc0000034);
    list[2] = 8;
    CHECK(LAUNCH() == 0xc000000d);
    list[2] = 4;
    list[3] = 1;
    CHECK(LAUNCH() == 0x80000002);
    list[3] = 0;
    CHECK(LAUNCH() == 0xc0000005);
    list[3] = (ULONG_PTR)&policy;
    list[5] = 0x20015;
    list[6] = 4;
    list[7] = (ULONG_PTR)&policy;
    CHECK(LAUNCH() == 0xc000000d);
    list[0] = 5 * 8;
    policy = 1;
    CHECK(LAUNCH() == 0xc0000034); // No AppContainer token: OPT_OUT has no effect.
#undef LAUNCH
}

static DWORD query32(HANDLE token, DWORD cls) {
    DWORD value, len;
    CHECK(!NtQueryInformationToken(token, cls, &value, sizeof(value), &len) && len == sizeof(value));
    return value;
}

static void build_sd(DWORD* sd, const DWORD* sid, DWORD words) {
    const DWORD extra = words ? 8 + words * 4 : 0;
    sd[0] = 0x80040001; sd[1] = sd[2] = 48 + extra; sd[3] = 0; sd[4] = 20;
    sd[5] = ((28 + extra) << 16) | 2; sd[6] = extra ? 2 : 1;
    sd[7] = 0x00140000; sd[8] = 4; sd[9] = 0x101; sd[10] = 0x01000000; sd[11] = 0;
    if (extra) {
        sd[12] = extra << 16; sd[13] = 4;
        for (DWORD i = 0; i < words; ++i) sd[14 + i] = sid[i];
    }
    DWORD* owner = sd + 12 + extra / 4;
    owner[0] = 0x101; owner[1] = 0x05000000; owner[2] = 18;
}

static void same_sid(const DWORD* sid, const DWORD* expected, DWORD words) {
    CHECK(sid);
    for (DWORD i = 0; i < words; ++i) CHECK(sid[i] == expected[i]);
}

static void access(HANDLE token, DWORD* sd, DWORD want_status, DWORD want_granted) {
    DWORD mapping[] = {4, 2, 8, 15}, priv[8], len = sizeof(priv);
    DWORD granted = 0xffffffffu, status = 0xffffffffu;
    CHECK(!NtAccessCheck(sd, token, 4, mapping, priv, &len, &granted, &status) &&
          status == want_status && granted == want_granted);
}

void mainCRTStartup(void) {
    static DWORD pkg_sid[] = {0x801, 0x0f000000, 2, 11, 22, 33, 44, 55, 66, 77};
    static DWORD cap_sid[] = {0xa01, 0x0f000000, 3, 1024, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008};
    HANDLE primary, reduced, lowbox = 0, imp = 0;
    HANDLE objs[6];
    ULONG_PTR io[2];
    CHECK(!NtOpenProcessTokenEx((HANDLE)-1, 0xce, 0, &primary));
    CHECK(CreateRestrictedToken(primary, 1, 0, 0, 0, 0, 0, 0, &reduced));
    DWORD low_sid[] = {0x101, 0x10000000, 0x1000};
    SidAttr label = {low_sid, 0x20};
    CHECK(!NtSetInformationToken(reduced, 25, &label, sizeof(label)));
    CHECK(query32(reduced, 21) == 1);
    ULONG_PTR label_buf[8];
    DWORD len;
    CHECK(!NtQueryInformationToken(reduced, 25, label_buf, sizeof(label_buf), &len) &&
          ((DWORD*)label_buf[0])[2] == 0x1000);
    Attr root = OA(0, ROOT);
    CHECK(!NtCreateDirectoryObject(&objs[0], 0xf000f, &root));
    Attr rpc = OA(objs[0], L"RPC Control");
    CHECK(!NtCreateDirectoryObject(&objs[1], 0xf000f, &rpc));
    Attr global = OA(objs[0], L"Global");
    CHECK(!NtCreateDirectoryObject(&objs[2], 0xf000f, &global));
    Unicode target = STR(ROOT);
    Attr local = OA(objs[0], L"Local");
    CHECK(!NtCreateSymbolicLinkObject(&objs[3], 1, &local, &target));
    Attr session = OA(objs[0], L"Session");
    CHECK(!NtCreateSymbolicLinkObject(&objs[4], 1, &session, &target));
    Attr pipe = OA(0, L"\\Device\\NamedPipe\\Sessions\\1\\AppContainerNamedObjects\\" PKG);
    CHECK(!NtCreateFile(&objs[5], 0x1f0006, &pipe, io, 0, 0, 3, 3, 1, 0, 0));
    CreateLowBox create = (CreateLowBox)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateLowBoxToken");
    CHECK(create);
    SidAttr cap = {cap_sid, 4};
    DWORD bad_sid[10];
    for (DWORD i = 0; i < 10; ++i) bad_sid[i] = pkg_sid[i];
    bad_sid[9] += 1; // package SID that does not match the directory
    HANDLE bad_out = 0;
    CHECK(create(&bad_out, reduced, 0x4e, 0, bad_sid, 1, &cap, 6, objs) != 0);
    CHECK(!create(&lowbox, reduced, 0x4f, 0, pkg_sid, 1, &cap, 6, objs) && lowbox);
    for (DWORD i = 0; i < 6; ++i) CHECK(CloseHandle(objs[i]));
    CHECK(query32(lowbox, 29) == 1);
    CHECK(!query32(reduced, 46) && !query32(lowbox, 46));
    check_policy(lowbox);
    ULONG_PTR caps[16], sid_buf[6];
    DWORD need;
    CHECK(NtQueryInformationToken(lowbox, 30, 0, 0, &need) == 0xc0000023 && need <= sizeof(caps));
    CHECK(!NtQueryInformationToken(lowbox, 30, caps, sizeof(caps), &len) && len == need && caps[0] == 1 && (caps[2] & 4));
    same_sid((DWORD*)caps[1], cap_sid, 12);
    CHECK(NtQueryInformationToken(lowbox, 31, 0, 0, &need) == 0xc0000023 && need == sizeof(sid_buf));
    CHECK(!NtQueryInformationToken(lowbox, 31, sid_buf, sizeof(sid_buf), &len) && len == sizeof(sid_buf));
    same_sid((DWORD*)sid_buf[0], pkg_sid, 10);
    DWORD qos[3] = {12, 2, 0};
    ULONG_PTR attrs[6] = {48, 0, 0, 0, 0, (ULONG_PTR)qos};
    CHECK(!NtDuplicateToken(lowbox, 0x4e, attrs, 0, 2, &imp) && imp);
    DWORD sd[32];
    build_sd(sd, 0, 0);
    access(imp, sd, 0xc0000022, 0);
    build_sd(sd, bad_sid, 10);
    access(imp, sd, 0xc0000022, 0);
    build_sd(sd, pkg_sid, 10);
    access(imp, sd, 0, 4);
    build_sd(sd, cap_sid, 12);
    access(imp, sd, 0, 4);
    DWORD apps[] = {0x201, 0x0f000000, 2, 1};
    build_sd(sd, apps, 4);
    access(imp, sd, 0, 4);
    apps[3] = 2;
    build_sd(sd, apps, 4);
    access(imp, sd, 0, 4);
    CHECK(CloseHandle(imp) && CloseHandle(lowbox) && CloseHandle(reduced) && CloseHandle(primary));
    CHECK(NtOpenDirectoryObject(&imp, 1, &root) == 0xc0000034);
    test_out("lowbox ok\n");
    ExitProcess(0);
}
