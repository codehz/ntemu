#include "win.h"

__declspec(dllimport) DWORD NtOpenProcessTokenEx(HANDLE, DWORD, DWORD, HANDLE*);
__declspec(dllimport) DWORD NtOpenThreadToken(HANDLE, DWORD, BOOL, HANDLE*);
__declspec(dllimport) DWORD NtDuplicateToken(HANDLE, DWORD, void*, BOOL, DWORD, HANDLE*);
__declspec(dllimport) DWORD NtSetInformationThread(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtQueryInformationToken(HANDLE, DWORD, void*, DWORD, DWORD*);
__declspec(dllimport) DWORD NtSetInformationToken(HANDLE, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtAdjustGroupsToken(HANDLE, BYTE, void*, DWORD, void*, DWORD*);
__declspec(dllimport) DWORD NtAccessCheck(void*, HANDLE, DWORD, DWORD*, void*, DWORD*, DWORD*, DWORD*);
__declspec(dllimport) DWORD NtAccessCheckAndAuditAlarm(void*, void*, void*, void*, void*, DWORD,
                                                      DWORD*, BYTE, DWORD*, DWORD*, BYTE*);
typedef DWORD (*QueryAttributes)(HANDLE, void*, DWORD, void*, DWORD, DWORD*);

__declspec(dllimport) DWORD NtAllocateLocallyUniqueId(ULONG_PTR*);
typedef DWORD (*CreateToken)(HANDLE*, DWORD, void*, DWORD, void*, void*, void*, void*,
                                            void*, void*, void*, void*, void*, void*, void*, void*, void*);

// Administrator is not LocalSystem: the System-only gate rejects before
// any input is consulted, so even a fully formed primary-token request fails.
static void check_create_token_denied(void) {
    HANDLE h = 0;
    CreateToken NtCreateTokenEx = (CreateToken)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateTokenEx");
    if (!NtCreateTokenEx) test_fail("no NtCreateTokenEx\n", 32);
    DWORD status = NtCreateTokenEx(&h, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (status != 0xc0000022 || h) test_fail("ordinary user create token\n", 31);
}

// The child shares the logon, but neither its token ID nor a newly
// allocated LUID may collide with one allocated by the parent.
static void check_luid_uniqueness(void) {
    HANDLE token;
    ULONG_PTR stats[7], fresh;
    DWORD need;
    if (NtOpenProcessTokenEx((HANDLE)-1, 8, 0, &token) ||
        NtQueryInformationToken(token, 10, stats, sizeof(stats), &need) || need != sizeof(stats))
        test_fail("luid: TokenStatistics\n", 21);
    CloseHandle(token);
    if (NtAllocateLocallyUniqueId(&fresh) || !stats[1] || !stats[0] || !fresh ||
        stats[0] == stats[1] || stats[0] == fresh || stats[1] == fresh)
        test_fail("luid: local collision\n", 22);
    WORD value[49];
    if (GetEnvironmentVariableW(L"NTEMU_LUID_PARENT", value, 49) == 48) {
        ULONG_PTR parent[3] = {0};
        for (unsigned i = 0; i < 48; ++i) parent[i / 16] = 16 * parent[i / 16] + value[i] - L'A';
        if (parent[0] != stats[1]) test_fail("luid: wrong logon\n", 23);
        for (unsigned i = 1; i < 3; ++i)
            if (parent[i] == stats[0] || parent[i] == fresh) test_fail("luid: child collision\n", 24);
        ExitProcess(0);
    }
    ULONG_PTR ids[] = {stats[1], stats[0], fresh};
    for (unsigned i = 0; i < 48; ++i) value[i] = L'A' + ((ids[i / 16] >> (60 - 4 * (i % 16))) & 15);
    value[48] = 0;
    if (!SetEnvironmentVariableW(L"NTEMU_LUID_PARENT", value)) test_fail("luid: environment\n", 25);
    char path[600], cmd[600];
    struct STARTUPINFOA si;
    struct PROCESS_INFORMATION pi;
    test_sibling(path, sizeof(path), "token.exe");
    test_copy(cmd, path);
    test_zero(&si, sizeof(si));
    test_zero(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(path, cmd, 0, 0, 0, 0, 0, 0, &si, &pi))
        test_fail("luid: spawn child failed\n", 29);
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    SetEnvironmentVariableW(L"NTEMU_LUID_PARENT", 0);
    if (wr != WAIT_OBJECT_0 || code != 0) test_fail("luid: child check failed\n", 30);
}


static DWORD query(HANDLE token, DWORD cls) {
    DWORD result, len;
    if (NtQueryInformationToken(token, cls, &result, 4, &len) || len != 4) test_fail("query\n", 1);
    return result;
}

typedef struct { DWORD* sid; DWORD attributes; } Group;
typedef struct { DWORD count; Group groups[12]; DWORD storage[64]; } Groups;

static void check_logon(HANDLE primary, HANDLE copy) {
    Groups all, logon;
    DWORD need, len;
    if (NtQueryInformationToken(primary, 11, &all, sizeof(all), &len) || all.count || len != 8)
        test_fail("restricted SIDs\n", 20);
    if (NtQueryInformationToken(primary, 2, 0, 0, &need) != 0xc0000023 || need > sizeof(all) ||
        NtQueryInformationToken(primary, 2, &all, need, &len) || len != need || all.count > 12 ||
        NtQueryInformationToken(copy, 28, &logon, sizeof(logon), &len) || logon.count != 1)
        test_fail("logon query\n", 12);
    DWORD* sid = logon.groups[0].sid;
    // The logon SID has its own LUID, distinct from the account SID.
    if (sid[0] != 0x301 || sid[1] != 0x05000000 || sid[2] != 5 ||
        !(sid[3] || sid[4]) ||
        logon.groups[0].attributes != 0xc0000007)
        test_fail("logon SID\n", 13);
    DWORD found = 0;
    for (DWORD i = 0; i < all.count; ++i) {
        if (!(all.groups[i].attributes & 0xc0000000)) continue;
        if (all.groups[i].attributes != logon.groups[0].attributes) test_fail("logon flags\n", 14);
        for (DWORD j = 0; j < 5; ++j)
            if (all.groups[i].sid[j] != sid[j]) test_fail("logon copy\n", 15);
        ++found;
    }
    if (found != 1) test_fail("logon group count\n", 16);
    logon.groups[0].attributes = 0;
    if (NtAdjustGroupsToken(copy, 0, &logon, 0, 0, 0) != 0xc000005d)
        test_fail("mandatory logon group\n", 17);
    // A DACL granting access only to this logon must match the duplicate.
    DWORD sd[] = {0x80040001, 56, 56, 0, 20, 0x00240002, 1, 0x001c0000, 6,
                  sid[0], sid[1], sid[2], sid[3], sid[4], 0x101, 0x05000000, 18};
    DWORD mapping[] = {4, 2, 8, 15}, priv[8], granted, status;
    len = sizeof(priv);
    if (NtAccessCheck(sd, copy, 6, mapping, priv, &len, &granted, &status) || status || granted != 6)
        test_fail("logon ACL\n", 18);
    BYTE close = 0;
    if (NtAccessCheckAndAuditAlarm(0, 0, 0, 0, sd, 6, mapping, 0, &granted, &status, &close) != 0xc0000061)
        test_fail("audit requires SeAuditPrivilege\n", 19);
}

typedef DWORD (*FilterToken)(HANDLE, DWORD, void*, void*, void*, HANDLE*);

// S-1-5-32-544 (Administrators), S-1-1-0 (World) and S-1-5-12.
static DWORD admins_sid[] = {0x201, 0x05000000, 32, 544};
static DWORD world_sid[] = {0x101, 0x01000000, 0};
static DWORD restricting_sid[] = {0x101, 0x05000000, 12};

typedef struct { DWORD count; Group groups[2]; DWORD storage[32]; } FilterGroups;

static void filter_list(FilterGroups* list, DWORD* sid) {
    test_zero(list, sizeof(*list));
    list->count = 1;
    list->groups[0].sid = sid;
}

// Single-ACE descriptor for the LocalSystem owner/group.
static void build_sd_1ace(DWORD* sd, DWORD* sid, DWORD mask) {
    sd[0] = 0x80040001; sd[1] = 48; sd[2] = 48; sd[3] = 0; sd[4] = 20;
    sd[5] = 0x001c0002; sd[6] = 1;
    sd[7] = 0x00140000; sd[8] = mask; sd[9] = sid[0]; sd[10] = sid[1]; sd[11] = sid[2];
    sd[12] = 0x101; sd[13] = 0x05000000; sd[14] = 18;
    if (sid[0] == 0x201) {
        sd[1] = sd[2] = 52;
        sd[5] = 0x00200002;
        sd[7] = 0x00180000;
        sd[12] = sid[3]; sd[13] = 0x101; sd[14] = 0x05000000; sd[15] = 18;
    }
}

// Two-ACE descriptor: first SID grants mask1, second SID grants mask2.
static void build_sd_2ace(DWORD* sd, DWORD* sid1, DWORD mask1, DWORD* sid2, DWORD mask2) {
    sd[0] = 0x80040001; sd[1] = 68; sd[2] = 68; sd[3] = 0; sd[4] = 20;
    sd[5] = 0x00300002; sd[6] = 2;
    sd[7] = 0x00140000; sd[8] = mask1; sd[9] = sid1[0]; sd[10] = sid1[1]; sd[11] = sid1[2];
    sd[12] = 0x00140000; sd[13] = mask2; sd[14] = sid2[0]; sd[15] = sid2[1]; sd[16] = sid2[2];
    sd[17] = 0x101; sd[18] = 0x05000000; sd[19] = 18;
}

static void access(HANDLE token, DWORD* sd, DWORD desired, DWORD want_status, DWORD want_granted,
                   const char* msg, DWORD code) {
    DWORD mapping[] = {4, 2, 8, 15};
    DWORD priv[8], len = sizeof(priv), granted = 0xffffffffu, status = 0xffffffffu;
    if (NtAccessCheck(sd, token, desired, mapping, priv, &len, &granted, &status) ||
        status != want_status || granted != want_granted)
        test_fail(msg, code);
}

// Read (4) may pass, but the write bit (2) must never be granted.
static void access_write_denied(HANDLE token, DWORD* sd, const char* msg, DWORD code) {
    DWORD mapping[] = {4, 2, 8, 15};
    DWORD priv[8], len = sizeof(priv), granted = 0xffffffffu, status = 0xffffffffu;
    if (NtAccessCheck(sd, token, 6, mapping, priv, &len, &granted, &status) ||
        status != 0xc0000022 || (granted & 2))
        test_fail(msg, code);
}

static void query_groups(HANDLE token, DWORD cls, Groups* out) {
    DWORD need, len;
    if (NtQueryInformationToken(token, cls, 0, 0, &need) != 0xc0000023 || need > sizeof(*out) ||
        NtQueryInformationToken(token, cls, out, need, &len) || len != need)
        test_fail("filter: group query\n", 65);
}

// A disabled group may stay listed (available) but must not carry the
// SE_GROUP_ENABLED bit; an enabled group must carry it.
static void group_enabled(HANDLE token, DWORD* sid, DWORD words, BOOL want, const char* msg, DWORD code) {
    Groups all;
    query_groups(token, 2, &all);
    BOOL found = 0, enabled = 0;
    for (DWORD i = 0; i < all.count; ++i) {
        if (!all.groups[i].sid) continue;
        for (DWORD j = 0; j < words; ++j)
            if (all.groups[i].sid[j] != sid[j]) goto next;
        found = 1;
        enabled = (all.groups[i].attributes & 4) != 0;
        if (!want && !(all.groups[i].attributes & 0x10)) test_fail(msg, code);
        break;
    next: ;
    }
    if (want ? !(found && enabled) : !(found && !enabled)) test_fail(msg, code);
}

static void restricted_sids(HANDLE token, DWORD want, const char* msg, DWORD code) {
    Groups list;
    query_groups(token, 11, &list);
    if (list.count != want) test_fail(msg, code);
    // AuthZ consumes the same user, groups and restrictions in a single
    // TokenGroupsAndPrivileges query. In particular keep deny-only flags.
    struct Array { DWORD count, length; Group* data; };
    struct { struct Array sids, restricted, privileges; ULONG_PTR auth; BYTE storage[1024]; } info;
    DWORD need, len;
    Groups groups;
    query_groups(token, 2, &groups);
    if (NtQueryInformationToken(token, 13, 0, 0, &need) != 0xc0000023 || need > sizeof(info) ||
        NtQueryInformationToken(token, 13, &info, need, &len) || len != need || !info.auth ||
        info.sids.count != groups.count + 1 || !info.sids.data[0].sid || info.restricted.count != want ||
        info.privileges.length != info.privileges.count * 12 ||
        (want ? !info.restricted.data : info.restricted.data != 0)) test_fail(msg, code);
    for (DWORD i = 0; i < groups.count; ++i)
        if (info.sids.data[i + 1].attributes != groups.groups[i].attributes) test_fail(msg, code);
    if (want == 1) {
        DWORD* sid = list.groups[0].sid;
        for (DWORD i = 0; i < 3; ++i)
            if (info.restricted.data[0].sid[i] != restricting_sid[i]) test_fail(msg, code);
        if (!sid || sid[0] != restricting_sid[0] || sid[1] != restricting_sid[1] ||
            sid[2] != restricting_sid[2])
            test_fail(msg, code);
    }
}

// NtAccessCheck only evaluates impersonation tokens, so duplicate a
// filtered primary token into kind 2 for the access checks.
static HANDLE impersonate(HANDLE src, DWORD code) {
    DWORD qos[3] = {12, 2, 0};
    ULONG_PTR attrs[6] = {48, 0, 0, 0, 0, (ULONG_PTR)qos};
    HANDLE out = 0;
    if (NtDuplicateToken(src, 0x4e, attrs, 0, 2, &out) || !out)
        test_fail("filter: duplicate for access check\n", code);
    return out;
}

static DWORD privilege_mask(HANDLE token, DWORD* enabled) {
    DWORD priv[1 + 3 * 32], len, mask = 0;
    if (NtQueryInformationToken(token, 3, priv, sizeof(priv), &len) || priv[0] > 32 ||
        len != (1 + 3 * priv[0]) * sizeof(DWORD)) test_fail("lua: privileges\n", 69);
    *enabled = 0;
    for (DWORD i = 0; i < priv[0]; ++i) {
        DWORD* entry = priv + 1 + 3 * i;
        if (entry[1] || entry[0] >= 32) test_fail("lua: privilege LUID\n", 70);
        mask |= 1u << entry[0];
        if (entry[2] & 2) *enabled |= 1u << entry[0];
    }
    return mask;
}

static void check_lua_token(FilterToken filter, HANDLE source, DWORD* sd_admin, DWORD* deny_world) {
    DWORD enabled, after, available = privilege_mask(source, &enabled);
    DWORD standard = (1u << 19) | (1u << 23) | (1u << 25);
    HANDLE lua = 0;
    if (filter(source, 4, 0, 0, 0, &lua) || !lua || query(lua, 8) != 2 ||
        query(lua, 9) != query(source, 9) || !query(lua, 21))
        test_fail("lua: impersonation token\n", 71);
    if (privilege_mask(lua, &after) != (available & standard) || after != (enabled & standard))
        test_fail("lua: privileged rights retained or added\n", 72);
    restricted_sids(lua, 0, "lua: unexpected restricting SID\n", 73);
    group_enabled(lua, admins_sid, 4, 0, "lua: Administrators not deny-only\n", 74);
    if (NtAdjustGroupsToken(lua, 1, 0, 0, 0, 0)) test_fail("lua: reset groups\n", 75);
    access(lua, sd_admin, 6, 0xc0000022, 0, "lua: Administrators granted\n", 76);
    access(lua, deny_world, 6, 0xc0000022, 0, "lua: deny ACE ignored\n", 77);
    DWORD sd_world[15];
    build_sd_1ace(sd_world, world_sid, 6);
    access(lua, sd_world, 6, 0, 6, "lua: World grant lost\n", 78);
    CloseHandle(lua);
    if (query(source, 21) || privilege_mask(source, &after) != available || after != enabled)
        test_fail("lua: source changed\n", 79);
    access(source, sd_admin, 6, 0, 6, "lua: source grant lost\n", 80);
}

static void check_filter_token(HANDLE primary) {
    FilterToken filter = (FilterToken)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtFilterToken");
    if (!filter) test_fail("NtFilterToken missing\n", 40);
    // Disabling Administrators makes it deny-only: it never grants, the
    // grant that worked on the original is denied, and the original token
    // is untouched.
    FilterGroups disable;
    filter_list(&disable, admins_sid);
    HANDLE denied = 0;
    if (filter(primary, 0, &disable, 0, 0, &denied) || !denied)
        test_fail("filter: disable Administrators\n", 41);
    DWORD sd_admin[16];
    build_sd_1ace(sd_admin, admins_sid, 6);
    HANDLE primary_imp = impersonate(primary, 42);
    access(primary_imp, sd_admin, 6, 0, 6, "filter: original Administrators grant\n", 42);
    HANDLE denied_imp = impersonate(denied, 43);
    access(denied_imp, sd_admin, 6, 0xc0000022, 0, "filter: disabled Administrators deny\n", 43);
    access(denied_imp, sd_admin, 4, 0xc0000022, 0, "filter: disabled Administrators read deny\n", 44);
    if (query(denied, 8) != 1 || query(denied, 21) == 0)
        test_fail("filter: disabled token state\n", 45);
    restricted_sids(denied, 0, "filter: disable-only restricting list\n", 46);
    group_enabled(primary, admins_sid, 4, 1, "filter: original Administrators enabled\n", 47);
    group_enabled(denied, admins_sid, 4, 0, "filter: Administrators disabled\n", 48);
    disable.groups[0].attributes = 4;
    if (NtAdjustGroupsToken(denied, 0, &disable, 0, 0, 0) != 0xc00002b3)
        test_fail("filter: reenabled deny-only group\n", 66);
    DWORD deny_world[] = {0x80040001, 72, 72, 0, 20, 0x00340002, 2,
                          0x00180001, 6, 0x201, 0x05000000, 32, 544,
                          0x00140000, 6, 0x101, 0x01000000, 0,
                          0x101, 0x05000000, 18};
    access(denied_imp, deny_world, 6, 0xc0000022, 0, "filter: deny ACE ignored\n", 67);
    check_lua_token(filter, primary_imp, sd_admin, deny_world);
    CloseHandle(denied_imp);
    // A duplicate of the filtered token retains the deny-only filtering.
    DWORD qos[3] = {12, 2, 0};
    ULONG_PTR attrs[6] = {48, 0, 0, 0, 0, (ULONG_PTR)qos};
    HANDLE dup = 0;
    if (NtDuplicateToken(denied, 0x4e, attrs, 1, 2, &dup) || !dup)
        test_fail("filter: duplicate disabled token\n", 49);
    access(dup, sd_admin, 6, 0xc0000022, 0, "filter: duplicate denies\n", 50);
    access(dup, deny_world, 6, 0xc0000022, 0, "filter: effective-only lost deny ACE\n", 68);
    if (query(dup, 8) != 2 || query(dup, 21) == 0)
        test_fail("filter: duplicate state\n", 51);
    restricted_sids(dup, 0, "filter: duplicate restricting list\n", 52);
    CloseHandle(dup);
    CloseHandle(denied);
    if (query(primary, 21) != 0) test_fail("filter: original mutated\n", 53);
    restricted_sids(primary, 0, "filter: original restricting list\n", 54);
    group_enabled(primary, admins_sid, 4, 1, "filter: original Administrators retained\n", 55);
    // A restricting SID that is not an ordinary group: reads are exempt
    // under WRITE_RESTRICTED, writes need a matching ACE for it.
    FilterGroups restricted;
    filter_list(&restricted, restricting_sid);
    HANDLE filtered = 0;
    if (filter(primary, 0x8, 0, 0, &restricted, &filtered) || !filtered)
        test_fail("filter: restricting SID\n", 56);
    if (query(filtered, 8) != 1 || query(filtered, 21) == 0)
        test_fail("filter: restricting token state\n", 57);
    restricted_sids(filtered, 1, "filter: restricting SID list\n", 58);
    DWORD sd_world[15];
    build_sd_1ace(sd_world, world_sid, 6);
    access(primary_imp, sd_world, 6, 0, 6, "filter: original World grant\n", 59);
    HANDLE filtered_imp = impersonate(filtered, 60);
    access(filtered_imp, sd_world, 4, 0, 4, "filter: write-restricted read\n", 60);
    access_write_denied(filtered_imp, sd_world, "filter: write-restricted write\n", 61);
    DWORD sd_both[20];
    build_sd_2ace(sd_both, world_sid, 6, restricting_sid, 6);
    access(filtered_imp, sd_both, 6, 0, 6, "filter: second ACE grants write\n", 62);
    access(filtered_imp, sd_both, 4, 0, 4, "filter: second ACE read\n", 63);
    CloseHandle(filtered_imp);
    CloseHandle(filtered);
    CloseHandle(primary_imp);
    if (query(primary, 21) != 0) test_fail("filter: original mutated (restricting)\n", 64);
}

static DWORD __stdcall isolated(void* arg) {
    HANDLE h;
    if (query((HANDLE)-6, 8) != 1 || NtOpenThreadToken((HANDLE)-2, 8, 0, &h) != 0xc000007c)
        test_fail("thread isolation\n", 2);
    return 0;
}

void mainCRTStartup(void) {
    check_create_token_denied();
    check_luid_uniqueness();
    HANDLE self = (HANDLE)-2, primary, copy, opened, empty = 0;
    DWORD qos[3] = {12, 2, 0};
    ULONG_PTR attrs[6] = {48, 0, 0, 0, 0, (ULONG_PTR)qos};
    if (NtOpenProcessTokenEx((HANDLE)-1, 0x4e, 0, &primary) || query(primary, 8) != 1)
        test_fail("primary\n", 3);
    ULONG_PTR stats[7];
    DWORD need;
    if (NtQueryInformationToken(primary, 10, stats, sizeof(stats), &need) || need != sizeof(stats) ||
        !stats[0] || !stats[1] || stats[0] == stats[1])
        test_fail("primary statistics\n", 3);
    DWORD release = 0;
    if (NtDuplicateToken(primary, 0x100, attrs, 0, 2, &copy) ||
        NtSetInformationToken(copy, 14, &release, sizeof(release)) != 0xc0000061)
        test_fail("session reference privilege\n", 20);
    CloseHandle(copy);
    ULONG_PTR claims[2] = {~0ull, ~0ull};
    QueryAttributes attributes = (QueryAttributes)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                                               "NtQuerySecurityAttributesToken");
    if (!attributes || attributes(primary, 0, 0, 0, 0, &need) != 0xc0000023 || need != sizeof(claims) ||
        attributes(primary, 0, 0, claims, need, &need) || claims[0] != 1 || claims[1])
        test_fail("unpackaged token claims\n", 10);
    claims[0] = claims[1] = ~0ull;
    if (NtQueryInformationToken(primary, 39, 0, 0, &need) != 0xc0000023 || need != sizeof(claims) ||
        NtQueryInformationToken(primary, 39, claims, need, &need) || claims[0] != 1 || claims[1])
        test_fail("token security attributes\n", 19);
    typedef DWORD (*PackageName)(HANDLE, DWORD*, WORD*);
    PackageName package = (PackageName)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetPackageFullName");
    WORD name[128];
    need = 128;
    if (!package || package((HANDLE)-1, &need, name) != 15700) // APPMODEL_ERROR_NO_PACKAGE
        test_fail("unpackaged process\n", 20);
    ULONG_PTR filter[] = {0x00080006, (ULONG_PTR)L"app"};
    if (attributes(primary, filter, 1, claims, sizeof(claims), &need) != 0xc0000225)
        test_fail("missing token claim\n", 11);
    if (NtSetInformationThread(self, 5, &primary, 8) != 0xc00000a8) test_fail("bad type\n", 4);
    if (NtDuplicateToken(primary, 0, attrs, 0, 2, &copy) || NtSetInformationThread(self, 5, &copy, 8))
        test_fail("assign\n", 5);
    check_logon(primary, copy);
    check_filter_token(primary);
    CloseHandle(copy);
    if (query((HANDLE)-6, 8) != 2 || query((HANDLE)-5, 9) != 2 || query((HANDLE)-4, 8) != 1 ||
        NtOpenThreadToken(self, 8, 0, &opened)) test_fail("effective\n", 6);
    if (NtDuplicateToken(opened, 0, attrs, 0, 2, &copy) != 0xc0000022 ||
        NtSetInformationThread(self, 5, &opened, 8) != 0xc0000022) test_fail("access\n", 7);
    HANDLE t = CreateThread(0, 0, isolated, 0, 0, 0);
    if (!t || WaitForSingleObject(t, 5000)) test_fail("worker\n", 8);
    if (NtSetInformationThread(self, 5, &empty, 8) || query(opened, 8) != 2) test_fail("revert\n", 9);
    isolated(0);
    CloseHandle(t);
    CloseHandle(opened);
    CloseHandle(primary);
    test_out("token ok\n");
    ExitProcess(0);
}
