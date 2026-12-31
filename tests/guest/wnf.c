// WNF state name lifecycle and state data query/update.
#include "win.h"

typedef DWORD (*PfnCreateWnf)(void* out, DWORD lifetime, DWORD scope, DWORD persist, void* type,
                              DWORD max_size, void* sd);
typedef DWORD (*PfnDeleteWnfName)(void* name);
typedef DWORD (*PfnDeleteWnfData)(void* name, void* type, void* scope);
typedef DWORD (*PfnUpdateWnf)(void* name, const void* data, DWORD len, void* type, void* ts, DWORD stamp,
                              DWORD check);
typedef DWORD (*PfnQueryWnf)(void* name, void* type, void* scope, DWORD* stamp, void* buf, DWORD* size);
typedef DWORD (*Subscribe)(void*, DWORD, DWORD, ULONG_PTR*);
typedef DWORD (*Complete)(void*, ULONG_PTR, DWORD, DWORD, void*, DWORD);
typedef DWORD (*Unsubscribe)(void*);
typedef DWORD (*RegisterChange)(void (*)(void*), void*, ULONG_PTR*, HANDLE*);
typedef void (*UnregisterChange)(HANDLE);

static void changed(void* context) { (void)context; }

static int wnf_equal(const unsigned char* a, const unsigned char* b, DWORD n) {
    while (n--) {
        if (*a++ != *b++) return 0;
    }
    return 1;
}

void mainCRTStartup(void) {
    void* ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) test_fail("wnf: ntdll missing\n", 1);
    PfnCreateWnf create = (PfnCreateWnf)GetProcAddress(ntdll, "NtCreateWnfStateName");
    PfnDeleteWnfName delete_name = (PfnDeleteWnfName)GetProcAddress(ntdll, "NtDeleteWnfStateName");
    PfnDeleteWnfData delete_data = (PfnDeleteWnfData)GetProcAddress(ntdll, "NtDeleteWnfStateData");
    PfnUpdateWnf update = (PfnUpdateWnf)GetProcAddress(ntdll, "NtUpdateWnfStateData");
    PfnQueryWnf query = (PfnQueryWnf)GetProcAddress(ntdll, "NtQueryWnfStateData");
    if (!create || !delete_name || !delete_data || !update || !query)
        test_fail("wnf: entry missing\n", 2);

    unsigned long long name = 0;
    if (create(&name, 0, 0, 0, 0, 0, 0) != 0 || name == 0) test_fail("wnf: create failed\n", 3);

    unsigned char buf[16];
    DWORD size = sizeof(buf), stamp = 0;
    if (query(&name, 0, 0, &stamp, buf, &size) != 0 || size != 0)
        test_fail("wnf: empty query failed\n", 4);

    static const unsigned char first[] = "wf1";
    static const unsigned char second[] = "wnf-ok";
    if (update(&name, first, 3, 0, 0, 0, 0) != 0) test_fail("wnf: update failed\n", 5);
    size = sizeof(buf);
    stamp = 0;
    if (query(&name, 0, 0, &stamp, buf, &size) != 0 || size != 3 || stamp == 0 ||
        !wnf_equal(buf, first, 3))
        test_fail("wnf: query mismatch\n", 6);

    Subscribe subscribe = (Subscribe)GetProcAddress(ntdll, "NtSubscribeWnfStateChange");
    Complete complete = (Complete)GetProcAddress(ntdll, "NtGetCompleteWnfStateSubscription");
    Unsubscribe unsubscribe = (Unsubscribe)GetProcAddress(ntdll, "NtUnsubscribeWnfStateChange");
    ULONG_PTR id = 0;
    if (!subscribe || !complete || !unsubscribe || subscribe(&name, stamp, 1, &id) || !id)
        test_fail("wnf: subscribe\n", 17);
    if (update(&name, second, 6, 0, 0, 0, 0) != 0) test_fail("wnf: second update failed\n", 7);
    size = 2;
    if (query(&name, 0, 0, &stamp, buf, &size) != 0xC0000023u || size != 6)
        test_fail("wnf: size report failed\n", 8);
    size = sizeof(buf);
    if (query(&name, 0, 0, &stamp, buf, &size) != 0 || size != 6 || !wnf_equal(buf, second, 6))
        test_fail("wnf: updated query failed\n", 9);
    struct {
        ULONG_PTR id, name;
        DWORD stamp, length, mask, type[4], offset;
        BYTE data[16];
    } record;
    if (complete(0, 0, 0, 0, &record, sizeof(record)) || record.id != id || record.name != name ||
        record.mask != 1 || record.stamp != stamp || record.length != 6 || record.offset != 48 ||
        !wnf_equal(record.data, second, 6) || unsubscribe(&name)) test_fail("wnf: delivery\n", 18);

    // Updating a well-known name without NtCreateWnfStateName must also work.
    unsigned long long well_known = 0x12345678ull;
    if (update(&well_known, first, 3, 0, 0, 0, 0) != 0) test_fail("wnf: upsert failed\n", 10);
    size = sizeof(buf);
    if (query(&well_known, 0, 0, &stamp, buf, &size) != 0 || size != 3 || !wnf_equal(buf, first, 3))
        test_fail("wnf: upsert query failed\n", 11);

    if (delete_data(&name, 0, 0) != 0) test_fail("wnf: delete data failed\n", 12);
    size = sizeof(buf);
    if (query(&name, 0, 0, &stamp, buf, &size) != 0 || size != 0)
        test_fail("wnf: cleared query failed\n", 13);
    if (delete_name(&name) != 0) test_fail("wnf: delete name failed\n", 14);
    size = sizeof(buf);
    if (query(&name, 0, 0, &stamp, buf, &size) != 0xC0000034u)
        test_fail("wnf: deleted name still queryable\n", 15);
    if (delete_name(&name) != 0xC0000034u) test_fail("wnf: missing delete status\n", 16);

    // Registration must work before any feature configuration update.
    RegisterChange reg = (RegisterChange)GetProcAddress(ntdll, "RtlRegisterFeatureConfigurationChangeNotification");
    UnregisterChange unreg = (UnregisterChange)GetProcAddress(ntdll, "RtlUnregisterFeatureConfigurationChangeNotification");
    HANDLE registration = 0;
    if (!reg || !unreg || reg(changed, 0, 0, &registration) || !registration)
        test_fail("wnf: feature notifications unavailable\n", 19);
    unreg(registration);

    test_out("wnf ok\n");
    ExitProcess(0);
}
