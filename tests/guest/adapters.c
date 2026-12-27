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
    release(links);
    if (!found) test_fail("loopback interface", 12);
    release(table);
    if (!loopback) test_fail("missing loopback", 5);
    test_out("adapters ok\n");
    ExitProcess(0);
}
