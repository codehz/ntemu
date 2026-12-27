#include "win.h"

__declspec(dllimport) HANDLE __stdcall LoadLibraryA(const char*);

typedef struct {
    BYTE address[28];
    ULONG_PTR luid;
    DWORD index, prefix_origin, suffix_origin, valid, preferred;
    BYTE prefix, skip;
    DWORD dad, scope;
    ULONG_PTR created;
} Row;
typedef struct { DWORD count; Row rows[1]; } Table;
typedef DWORD (__stdcall *GetUnicast)(WORD, Table**);
typedef void (__stdcall *FreeTable)(void*);
typedef DWORD (__stdcall *ToIndex)(const ULONG_PTR*, DWORD*);
typedef DWORD (__stdcall *ToLuid)(DWORD, ULONG_PTR*);
typedef struct {
    ULONG_PTR luid;
    DWORD index, guid[4];
    WORD alias[257], description[257];
    DWORD mac_length;
    BYTE mac[32], permanent[32];
    DWORD mtu, type;
    BYTE rest[1352 - 1132];
} IfRow;
typedef struct { DWORD count; IfRow rows[1]; } IfTable;
typedef DWORD (__stdcall *GetInterfaces)(IfTable**);
typedef DWORD (__stdcall *GetEntry)(IfRow*);
typedef void (*Changed)(void*, void*, DWORD);
typedef DWORD (*Subscribe)(WORD, Changed, void*, BYTE, HANDLE*);
typedef DWORD (*Cancel)(HANDLE);

static void changed(void* context, void* row, DWORD type) {
    if (type == 3 && !row) ++*(DWORD*)context;
}

void mainCRTStartup(void) {
    HANDLE dll = LoadLibraryA("iphlpapi.dll");
    if (!dll) test_fail("load ip helper", 1);
    GetUnicast get = (GetUnicast)GetProcAddress(dll, "GetUnicastIpAddressTable");
    FreeTable release = (FreeTable)GetProcAddress(dll, "FreeMibTable");
    if (!get || !release) test_fail("no IP helper", 2);
    Table* table = 0;
    DWORD err = get(0, &table);
    if (err || !table) test_fail("unicast table", err | 1);
    ToIndex to_index = (ToIndex)GetProcAddress(dll, "ConvertInterfaceLuidToIndex");
    ToLuid to_luid = (ToLuid)GetProcAddress(dll, "ConvertInterfaceIndexToLuid");
    if (!to_index || !to_luid) test_fail("missing conversions", 6);
    int loopback = 0;
    for (DWORD i = 0; i < table->count; ++i) {
        Row* row = table->rows + i;
        BYTE* p = row->address;
        if (!row->luid || (p[0] != 2 && p[0] != 23)) test_fail("bad address", 3);
        DWORD index = 0;
        ULONG_PTR luid = 0;
        DWORD a = to_index(&row->luid, &index);
        DWORD b = to_luid(row->index, &luid);
        if (a || !index || index != row->index) test_fail("interface index", 7);
        if (b || luid != row->luid) test_fail("interface LUID", 8);
        if (row->prefix > (p[0] == 2 ? 32 : 128)) test_fail("bad prefix", 4);
        if (p[0] == 2 && p[4] == 127 && !p[5] && !p[6] && p[7] == 1 && row->prefix == 8)
            loopback = 1;
    }
    GetInterfaces interfaces = (GetInterfaces)GetProcAddress(dll, "GetIfTable2");
    GetEntry entry = (GetEntry)GetProcAddress(dll, "GetIfEntry2");
    IfTable* links = 0;
    if (!interfaces || !entry) test_fail("missing interface APIs", 9);
    err = interfaces(&links);
    if (err) test_fail("interface table", err);
    if (!links || !links->count) test_fail("empty interface table", 9);
    int found = 0;
    for (DWORD i = 0; i < links->count; ++i) {
        IfRow* link = links->rows + i;
        if (!link->index || !link->luid || !link->alias[0] || !link->description[0] ||
            link->type != link->luid >> 48 || link->mac_length > 32)
            test_fail("interface fields", 10);
        if (link->type == 24 && link->mtu) found = 1;
        for (int by_index = 0; by_index < 2; ++by_index) {
            IfRow one;
            test_zero(&one, sizeof(one));
            if (by_index) one.index = link->index;
            else one.luid = link->luid;
            if (entry(&one) || one.index != link->index || one.luid != link->luid ||
                one.type != link->type || one.mtu != link->mtu || one.guid[0] != link->guid[0])
                test_fail("interface entry", 11);
        }
    }
    typedef DWORD (__stdcall *Adapters)(DWORD,DWORD,void*,void*,DWORD*);
    Adapters adapters = (Adapters)GetProcAddress(dll, "GetAdaptersAddresses");
    typedef struct Unicast {
        DWORD length, flags;
        struct Unicast *next;
        BYTE *address;
        DWORD size;
    } Unicast;
    typedef struct Adapter {
        DWORD length, index;
        struct Adapter *next;
        char *name;
        Unicast *first;
        void *anycast, *multicast;
        Unicast *dns;
    } Adapter;
    static ULONG_PTR buffer[8192];
    typedef DWORD (__stdcall *QueryConfig)(DWORD, DWORD, WORD*, void*, void*, DWORD*);
    HANDLE dnsapi = LoadLibraryA("dnsapi.dll");
    QueryConfig config = (QueryConfig)GetProcAddress(dnsapi, "DnsQueryConfig");
    if (!config) test_fail("missing DnsQueryConfig", 20);
    if (!adapters) test_fail("missing adapters", 13);
    const DWORD families[] = {0, 2, 23};
    for (int f = 0; f < 6; ++f) {
        DWORD family = families[f % 3], size = 0;
        DWORD flags = f < 3 ? 0 : 0x82e;
        err = adapters(family, flags, 0, 0, &size);
        if (err != 111 || !size || size > sizeof(buffer)) test_fail("adapter sizing", err | 1);
        err = adapters(family, flags, 0, buffer, &size);
        if (err) test_fail("adapters", err);
        for (DWORD i = 0; i < table->count; ++i) {
            Row *row = table->rows + i;
            if (family && family != row->address[0]) continue;
            Adapter *a = (Adapter*)buffer;
            while (a && a->index != row->index) a = a->next;
            if (!a || !a->name || !*a->name) test_fail("adapter identity", 14);
            if (flags && a->dns) test_fail("unexpected DNS list", 18);
            for (Unicast* dns = a->dns; dns; dns = dns->next) {
                BYTE* addr = dns->address;
                if (!addr || (addr[0] != 2 && addr[0] != 23) || (family && addr[0] != family) ||
                    dns->size < (addr[0] == 2 ? 16 : 28)) test_fail("DNS address", 19);
            }
            if (!f && !i) {
                // Compare the independently marshaled DNSAPI IPv4 list with IP Helper.
                DWORD servers[64], bytes = sizeof(servers);
                DWORD rc = config(6, 0, 0, 0, servers, &bytes);
                DWORD v4 = 0;
                for (Unicast* dns = a->dns; dns; dns = dns->next) {
                    if (dns->address[0] != 2) continue;
                    if (rc || bytes < 8 || servers[0] > (bytes - 4) / 4) test_fail("DNS configuration", rc | 1);
                    DWORD j = 0;
                    while (j < servers[0] && servers[j + 1] != *(DWORD*)(dns->address + 4)) ++j;
                    if (j == servers[0]) test_fail("DNS server mismatch", 21);
                    ++v4;
                }
                if (!v4 && !rc && servers[0]) test_fail("missing adapter DNS", 22);
            }
            int matched = 0;
            for (Unicast *u = a->first; u; u = u->next) {
                if (!u->address || u->size < 16 || (family && u->address[0] != family))
                    test_fail("adapter family", 15);
                if (u->address[0] != row->address[0]) continue;
                DWORD start = row->address[0] == 2 ? 4 : 8;
                DWORD end = start == 4 ? 8 : 24;
                if (u->size < end) test_fail("short sockaddr", 16);
                DWORD j = start;
                while (j < end && row->address[j] == u->address[j]) ++j;
                if (j == end) matched = 1;
            }
            if (!matched) test_fail("adapter address", 17);
        }
    }
    release(links);
    if (!found) test_fail("loopback interface", 12);
    release(table);
    if (!loopback) test_fail("missing loopback", 5);
    Subscribe subscribe = (Subscribe)GetProcAddress(dll, "NotifyIpInterfaceChange");
    Cancel cancel = (Cancel)GetProcAddress(dll, "CancelMibChangeNotify2");
    HANDLE watch = 0;
    DWORD initial = 0;
    if (!subscribe || !cancel || subscribe(2, changed, &initial, 1, &watch) || !watch || initial != 1)
        test_fail("initial interface notification", 23);
    if (cancel(watch)) test_fail("cancel interface notification", 24);
    test_out("adapters ok\n");
    ExitProcess(0);
}
