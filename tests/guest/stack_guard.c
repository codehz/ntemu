#include "win.h"

struct Memory {
    ULONG_PTR base, allocation;
    DWORD initial, pad;
    ULONG_PTR size;
    DWORD state, protect, type, tail;
};
__declspec(dllimport) ULONG_PTR VirtualQuery(const void*, struct Memory*, ULONG_PTR);
__declspec(dllimport) void* VirtualAlloc(void*, ULONG_PTR, DWORD, DWORD);
__declspec(dllimport) BOOL VirtualFree(void*, ULONG_PTR, DWORD);
__declspec(dllimport) BOOL VirtualProtect(void*, ULONG_PTR, DWORD, DWORD*);
ULONG_PTR __readgsqword(DWORD);
#pragma intrinsic(__readgsqword)

static __declspec(noinline) void touch(ULONG_PTR p) {
    *(volatile BYTE*)p = 7;
}

static volatile DWORD finished;
static DWORD __stdcall probe(void* worker) {
    volatile ULONG_PTR* teb = (volatile ULONG_PTR*)__readgsqword(0x30);
    ULONG_PTR low = teb[0x1478 / 8], limit = teb[2];
    struct Memory m;
    if (worker && teb[1] - limit < 65536) test_fail("commit\n", 1);
    if (!VirtualQuery((void*)low, &m, sizeof(m)) || m.state != 0x2000) test_fail("reserve\n", 2);
    for (int i = 0; i < 8; ++i) {
        limit -= 4096;
        if (!VirtualQuery((void*)limit, &m, sizeof(m)) || m.allocation != low ||
            m.state != 0x1000 || m.protect != 0x104) test_fail("guard\n", 3);
        touch(limit);
        if (teb[2] != limit) test_fail("limit\n", 4);
    }
    if (worker) {
        __try {
            while (limit > low) touch(limit -= 4096);
            test_fail("missing overflow\n", 5);
        } __except (_exception_code() == 0xc00000fd) {
            finished = 1;
        }
    }
    return 0;
}

void mainCRTStartup(void) {
    probe(0);
    void* page = VirtualAlloc(0, 4096, 0x3000, 0x104);
    if (!page) test_fail("alloc\n", 6);
    __try {
        touch((ULONG_PTR)page);
        test_fail("missing guard\n", 7);
    } __except (_exception_code() == 0x80000001) {
        touch((ULONG_PTR)page);
    }
    VirtualFree(page, 0, 0x8000);
    // V8 recommits writable code pages with PAGE_TARGETS_INVALID.
    page = VirtualAlloc(0, 4096, 0x3000, 4);
    struct Memory m;
    DWORD old;
    if (!page || VirtualAlloc(page, 4096, 0x1000, 0x40000020) != page ||
        !VirtualQuery(page, &m, sizeof(m)) || m.protect != 0x20 ||
        !VirtualProtect(page, 4096, 0x40000040, &old) || old != 0x20 ||
        VirtualProtect(page, 4096, 0x40000004, &old)) test_fail("CFG protection\n", 9);
    VirtualFree(page, 0, 0x8000);
    HANDLE h = CreateThread(0, 65536, probe, (void*)1, 0, 0);
    if (!h || WaitForSingleObject(h, 5000) || !finished) test_fail("worker\n", 8);
    CloseHandle(h);
    test_out("stack guard ok\n");
    ExitProcess(0);
}
