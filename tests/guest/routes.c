#include "win.h"

__declspec(dllimport) HANDLE __stdcall LoadLibraryA(const char*);
typedef struct { WORD family, port; BYTE data[24]; } Address;
typedef struct {
    ULONG_PTR luid;
    DWORD index;
    Address destination;
    DWORD bits;
    Address gateway;
    DWORD site, valid, preferred, metric, protocol, flags, age, origin;
} Route;
_Static_assert(sizeof(Route) == 104, "MIB_IPFORWARD_ROW2");
typedef struct { DWORD count; Route rows[1]; } Table;
typedef DWORD (__stdcall *Forward)(WORD, Table**);
typedef DWORD (__stdcall *Best)(ULONG_PTR*, DWORD, Address*, Address*, DWORD, Route*, Address*);
typedef void (__stdcall *Free)(void*);

static int loopback(Address* a) {
    int start = a->family == 2 ? 0 : 4;
    int end = start ? 19 : 3;
    for (int i = start; i < end; ++i)
        if (a->data[i] != (i == 0 ? 127 : 0)) return 0;
    return a->data[end] == 1;
}

void mainCRTStartup(void) {
    HANDLE dll = LoadLibraryA("iphlpapi.dll");
    if (!dll) test_fail("load ip helper", 1);
    Forward get = (Forward)GetProcAddress(dll, "GetIpForwardTable2");
    Best best = (Best)GetProcAddress(dll, "GetBestRoute2");
    DWORD (*best_interface)(Address*, DWORD*) = GetProcAddress(dll, "GetBestInterfaceEx");
    Free release = (Free)GetProcAddress(dll, "FreeMibTable");
    if (!get || !best || !best_interface || !release) test_fail("route APIs", 2);
    WORD families[] = {0, 2, 23};
    int seen = 0;
    for (int f = 0; f < 3; ++f) {
        Table* table = 0;
        DWORD err = get(families[f], &table);
        if (err || !table) test_fail("forward table", err | 1);
        int found = 0;
        for (DWORD i = 0; i < table->count; ++i) {
            Route* r = &table->rows[i];
            WORD family = r->destination.family;
            if ((f && family != families[f]) || (family != 2 && family != 23) ||
                !r->index || !r->luid || family != r->gateway.family || !r->protocol ||
                r->bits > (family == 2 ? 32 : 128)) test_fail("route fields", 3);
            if (!loopback(&r->destination)) continue;
            found |= family == 2 ? 1 : 2;
            if (!f) continue;
            DWORD index = 0;
            if (best_interface(&r->destination, &index) || index != r->index) test_fail("best interface", 7);
            for (int mode = 0; mode < 3; ++mode) {
                Address src;
                Route out;
                err = best(mode == 1 ? &r->luid : 0, mode == 2 ? r->index : 0,
                           mode == 2 ? &r->destination : 0, &r->destination, 0, &out, &src);
                if (err) test_fail("best route", err);
                if (src.family != family || !loopback(&src) || out.luid != r->luid ||
                    out.index != r->index || out.destination.family != family ||
                    !loopback(&out.destination) || out.bits != r->bits || out.gateway.family != family)
                    test_fail("loopback route", 4);
            }
        }
        release(table);
        if (!f) seen = found;
        else if (found != (seen & f)) test_fail("family filter", 5);
    }
    if (!(seen & 1)) test_fail("IPv4 loopback", 6);
    test_out("routes ok\n");
    ExitProcess(0);
}
