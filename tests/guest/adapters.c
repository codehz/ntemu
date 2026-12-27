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
    release(table);
    if (!loopback) test_fail("missing loopback", 5);
    test_out("adapters ok\n");
    ExitProcess(0);
}
