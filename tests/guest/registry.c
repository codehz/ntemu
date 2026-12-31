// Native hive reads and guest registry mutations.
#include "win.h"

typedef unsigned short WCHAR; typedef unsigned int NTSTATUS;
typedef struct { WORD Length, MaximumLength; DWORD pad; WCHAR* Buffer; } USTR;
typedef struct { DWORD Length, pad0; HANDLE RootDirectory; USTR* ObjectName; DWORD Attributes, pad1; void* sd; void* sqos; } OA;

typedef NTSTATUS (*PfnOpenKey)(HANDLE*, DWORD, OA*);
typedef NTSTATUS (*PfnCreateKey)(HANDLE*, DWORD, OA*, DWORD, USTR*, DWORD, DWORD*);
typedef NTSTATUS (*PfnDeleteKey)(HANDLE);
typedef NTSTATUS (*PfnDeleteValue)(HANDLE, USTR*);
typedef NTSTATUS (*PfnSetValue)(HANDLE, USTR*, DWORD, DWORD, const void*, DWORD);
typedef NTSTATUS (*PfnQueryValue)(HANDLE, USTR*, DWORD, void*, DWORD, DWORD*);
typedef NTSTATUS (*PfnQueryKey)(HANDLE, DWORD, void*, DWORD, DWORD*);
typedef NTSTATUS (*PfnSetInfo)(HANDLE, DWORD, const void*, DWORD);
typedef NTSTATUS (*PfnEnumKey)(HANDLE, DWORD, DWORD, void*, DWORD, DWORD*);
typedef NTSTATUS (*PfnEnumValue)(HANDLE, DWORD, DWORD, void*, DWORD, DWORD*);
typedef NTSTATUS (*PfnRenameKey)(HANDLE, USTR*);
typedef NTSTATUS (*PfnFlushKey)(HANDLE);

static USTR wstr(const WCHAR* s) {
    USTR u;
    u.Length = 0;
    while (s[u.Length]) ++u.Length;
    u.Length *= 2;
    u.MaximumLength = u.Length + 2;
    u.pad = 0;
    u.Buffer = (WCHAR*)s;
    return u;
}

static int u16_eq_ascii(const unsigned char* p, DWORD bytes, const char* s) {
    DWORD n = bytes / 2;
    DWORD i = 0;
    while (s[i]) {
        if (i >= n || *(const WCHAR*)(p + i * 2) != (WCHAR)(unsigned char)s[i]) return 0;
        ++i;
    }
    return i == n;
}

static int bytes_eq(const unsigned char* a, const unsigned char* b, DWORD n) {
    while (n--) if (*a++ != *b++) return 0;
    return 1;
}

static const WCHAR kUserSid[] =
    L"S-1-5-21-1385211251-3013365463-2380344196-1000";

void mainCRTStartup(void) {
    void* ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) test_fail("registry: ntdll missing\n", 1);
    PfnOpenKey NtOpenKey = (PfnOpenKey)GetProcAddress(ntdll, "NtOpenKey");
    PfnCreateKey NtCreateKey = (PfnCreateKey)GetProcAddress(ntdll, "NtCreateKey");
    PfnDeleteKey NtDeleteKey = (PfnDeleteKey)GetProcAddress(ntdll, "NtDeleteKey");
    PfnDeleteValue NtDeleteValueKey = (PfnDeleteValue)GetProcAddress(ntdll, "NtDeleteValueKey");
    PfnSetValue NtSetValueKey = (PfnSetValue)GetProcAddress(ntdll, "NtSetValueKey");
    PfnQueryValue NtQueryValueKey = (PfnQueryValue)GetProcAddress(ntdll, "NtQueryValueKey");
    PfnQueryKey NtQueryKey = (PfnQueryKey)GetProcAddress(ntdll, "NtQueryKey");
    PfnSetInfo set_info = (PfnSetInfo)GetProcAddress(ntdll, "NtSetInformationKey");
    PfnEnumKey NtEnumerateKey = (PfnEnumKey)GetProcAddress(ntdll, "NtEnumerateKey");
    PfnEnumValue NtEnumerateValueKey = (PfnEnumValue)GetProcAddress(ntdll, "NtEnumerateValueKey");
    PfnRenameKey NtRenameKey = (PfnRenameKey)GetProcAddress(ntdll, "NtRenameKey");
    PfnFlushKey NtFlushKey = (PfnFlushKey)GetProcAddress(ntdll, "NtFlushKey");
    if (!NtOpenKey || !NtCreateKey || !NtDeleteKey || !NtDeleteValueKey || !NtSetValueKey ||
        !NtQueryValueKey || !NtQueryKey || !NtEnumerateKey || !NtEnumerateValueKey ||
        !NtRenameKey || !NtFlushKey)
        test_fail("registry: entry missing\n", 2);

    unsigned char buf[512];

    // Base hive value query through the CurrentControlSet alias.
    static WCHAR codepage[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\CodePage";
    USTR up = wstr(codepage);
    OA oa = {sizeof(OA), 0, 0, &up, 0x40, 0, 0, 0};
    HANDLE h = 0;
    NTSTATUS st = NtOpenKey(&h, 0x20019, &oa);
    if (st != 0 || !h) test_fail("registry: base key open failed\n", 3);

    static WCHAR acp[] = L"ACP";
    USTR av = wstr(acp);
    DWORD ret = 0;
    st = NtQueryValueKey(h, &av, 2, buf, sizeof(buf), &ret);
    if (st != 0 || ret != 20 || buf[4] != 1 || buf[8] != 8)
        test_fail("registry: ACP query failed\n", 4);
    if (!bytes_eq(buf + 12, (const unsigned char*)(WCHAR*)L"936", 6))
        test_fail("registry: ACP value mismatch\n", 5);
    st = NtQueryValueKey(h, &av, 2, buf, 16, &ret);
    if (st != 0x80000005u || ret != 20 || buf[8] != 8 || buf[12] != '9')
        test_fail("registry: partial data\n", 50);
#ifdef REGISTRY_READ_ONLY
    ExitProcess(0);
#endif

    // Default value name (empty) and missing value status.
    static WCHAR missing[] = L"NoSuchValue";
    USTR mv = wstr(missing);
    ret = 123;
    st = NtQueryValueKey(h, &mv, 2, buf, sizeof(buf), &ret);
    if (st != 0xC0000034u) test_fail("registry: missing value status\n", 6);

    // QueryKey classes and KeyNameInformation overflow status.
    ret = 0;
    st = NtQueryKey(h, 3, buf, sizeof(buf), &ret);
    if (st != 0 || ret < 4 || !u16_eq_ascii(buf + 4, ret - 4, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Nls\\CodePage"))
        test_fail("registry: key name info mismatch\n", 7);
    ret = 0;
    st = NtQueryKey(h, 1, buf, sizeof(buf), &ret);
    if (st != 0 || ret != 40 || !u16_eq_ascii(buf + 24, 16, "CodePage"))
        test_fail("registry: key node info mismatch\n", 8);

    // Enumeration of fixed base keys and values.
    ret = 0;
    st = NtEnumerateValueKey(h, 0, 0, buf, sizeof(buf), &ret);
    if (st != 0 || ret < 12 || ret != 12 + *(DWORD*)(buf + 8))
        test_fail("registry: first value enum failed\n", 9);
    DWORD last = 0;
    for (DWORD i = 0;; ++i) {
        ret = 0;
        st = NtEnumerateValueKey(h, i, 0, buf, sizeof(buf), &ret);
        if (st == 0x8000001Au) break;
        if (st != 0 || i > 500) test_fail("registry: value enum drain failed\n", 10);
        last = i;
    }
    if (last < 20) test_fail("registry: value enum too short\n", 11);
    CloseHandle(h);

    // Handle metadata is available without granting access to the ACP value.
    if (NtOpenKey(&h, 8, &oa) || NtQueryKey(h, 7, buf, 4, &ret) || ret != 4 ||
        NtQueryKey(h, 3, buf, sizeof(buf), &ret) || ret < 4 ||
        !u16_eq_ascii(buf + 4, ret - 4, "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Nls\\CodePage"))
        test_fail("registry: enumerate-only handle metadata\n", 60);
    DWORD tags = 2, observed = 0;
    HANDLE other = 0;
    if (!set_info || set_info(h, 5, &tags, 3) != 0xc0000004u ||
        set_info(h, 5, 0, 4) != 0xc0000005u || set_info(h, 5, &tags, 4) ||
        NtQueryKey(h, 7, 0, 0, &ret) != 0xc0000023u || ret != 4 ||
        NtQueryKey(h, 7, &observed, 4, &ret) || observed != tags ||
        NtOpenKey(&other, 8, &oa) || NtQueryKey(other, 7, &observed, 4, &ret) || observed)
        test_fail("registry: per-open handle tags\n", 62);
    CloseHandle(other);
    if (NtQueryValueKey(h, &av, 2, buf, sizeof(buf), &ret) != 0xc0000022u ||
        NtEnumerateValueKey(h, 0, 0, buf, sizeof(buf), &ret) != 0xc0000022u ||
        NtQueryKey(h, 2, buf, sizeof(buf), &ret) != 0xc0000022u)
        test_fail("registry: enumerate-only value access\n", 61);
    CloseHandle(h);

    static WCHAR profile[] = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    USTR list = wstr(profile), user = wstr(kUserSid), image = wstr(L"ProfileImagePath");
    OA poa = {sizeof(OA), 0, 0, &list, 0x40, 0, 0, 0};
    HANDLE parent_profile;
    if (NtOpenKey(&parent_profile, 0x20019, &poa)) test_fail("registry: profile list\n", 63);
    poa.RootDirectory = parent_profile;
    poa.ObjectName = &user;
    if (NtOpenKey(&h, 1, &poa) || NtQueryValueKey(h, &image, 2, buf, sizeof(buf), &ret) ||
        ret != 12 + sizeof(L"C:\\Users\\user") || buf[4] != 2 ||
        !bytes_eq(buf + 12, (const unsigned char*)L"C:\\Users\\user", ret - 12))
        test_fail("registry: profile path\n", 64);
    CloseHandle(h);
    CloseHandle(parent_profile);

    static WCHAR syspath[] = L"\\Registry\\Machine\\System";
    USTR su = wstr(syspath);
    OA soa = {sizeof(OA), 0, 0, &su, 0x40, 0, 0, 0};
    h = 0;
    if (NtOpenKey(&h, 0x20019, &soa) != 0) test_fail("registry: SYSTEM open failed\n", 12);
    ret = 0;
    st = NtEnumerateKey(h, 0, 0, buf, 4, &ret);
    if (st != 0xC0000023u || ret <= 16 || ret > sizeof(buf)) test_fail("registry: enumerate small buffer\n", 13);
    DWORD required = ret;
    if (NtEnumerateKey(h, 0, 0, buf, required, &ret) || ret != required || ret != 16 + *(DWORD*)(buf + 12))
        test_fail("registry: enumerate exact buffer\n", 51);
    int saw_ccs = 0;
    for (DWORD i = 0; i < 40; ++i) {
        ret = 0;
        st = NtEnumerateKey(h, i, 0, buf, sizeof(buf), &ret);
        if (st != 0) break;
        if (u16_eq_ascii(buf + 16, *(DWORD*)(buf + 12), "CurrentControlSet")) saw_ccs = 1;
    }
    if (!saw_ccs) test_fail("registry: CurrentControlSet alias missing\n", 14);
    CloseHandle(h);

    // Create nested key relative to HKCU\Software, set/update/query values, enumerate, rename, delete.
    static WCHAR hkcu[] = L"\\Registry\\User\\";
    WCHAR userpath[160];
    unsigned k = 0;
    for (; hkcu[k]; ++k) userpath[k] = hkcu[k];
    unsigned sidn = 0;
    while (kUserSid[sidn]) { userpath[k++] = kUserSid[sidn++]; }
    static WCHAR rest[] = L"\\Software";
    for (unsigned j = 0; rest[j]; ++j) userpath[k++] = rest[j];
    userpath[k] = 0;
    USTR uu = wstr(userpath);
    OA uoa = {sizeof(OA), 0, 0, &uu, 0x40, 0, 0, 0};
    HANDLE parent = 0;
    if (NtOpenKey(&parent, 0x2001F, &uoa) != 0) test_fail("registry: HKCU Software open failed\n", 15);

    // A previous interrupted run can leave either name in the persistent overlay.
    __declspec(dllimport) void __stdcall GetSystemTimeAsFileTime(unsigned long long*);
    unsigned long long stamp;
    GetSystemTimeAsFileTime(&stamp);
    static WCHAR childname[] = L"ntemu_reg_test_0000000000000000";
    for (unsigned i = 0; i < 16; ++i, stamp >>= 4)
        childname[sizeof(childname) / sizeof(WCHAR) - 2 - i] = L"0123456789abcdef"[stamp & 15];
    USTR cn = wstr(childname);
    OA coa = {sizeof(OA), 0, parent, &cn, 0x40, 0, 0, 0};
    HANDLE child = 0;
    DWORD disp = 0;
    st = NtCreateKey(&child, 0xf003f, &coa, 0, 0, 0, &disp);
    if (st != 0 || disp != 1 || !child) test_fail("registry: create child failed\n", 16);

    // A Shell-shaped key is still ordinary storage: setting FFlags must
    // not create companion values or overwrite unrelated preferences.
    const WCHAR* parts[] = {L"Shell", L"Bags", L"1", L"ComDlgLegacy", L"{test}"};
    HANDLE keys[6] = {child};
    for (unsigned i = 0; i < 5; ++i) {
        USTR part = wstr(parts[i]);
        OA attrs = {sizeof(OA), 0, keys[i], &part, 0x40, 0, 0, 0};
        if (NtCreateKey(&keys[i+1], 0xf003f, &attrs, 0, 0, 0, &disp))
            test_fail("registry: create bag failed\n", 62);
    }
    USTR flags = wstr(L"FFlags");
    DWORD grid = 0x44;
    if (NtSetValueKey(keys[5], &flags, 0, 4, &grid, 4) ||
        NtEnumerateValueKey(keys[5], 1, 0, buf, sizeof(buf), &ret) != 0x8000001a)
        test_fail("registry: unexpected companion value\n", 63);
    for (unsigned i = 5; i; --i) {
        if (NtDeleteKey(keys[i])) test_fail("registry: delete bag failed\n", 64);
        CloseHandle(keys[i]);
    }

    static WCHAR vname[] = L"TestValue";
    USTR vn = wstr(vname);
    static const WCHAR hello[] = L"h\0i\0\0\0";
    st = NtSetValueKey(child, &vn, 0, 1, hello, 8);
    if (st != 0) test_fail("registry: set value failed\n", 17);
    static DWORD dword = 0x12345678;
    static WCHAR dname[] = L"Dword";
    USTR dn = wstr(dname);
    if (NtSetValueKey(child, &dn, 0, 4, &dword, 4) != 0) test_fail("registry: set dword failed\n", 18);
    ret = 0;
    st = NtQueryValueKey(child, &vn, 2, buf, sizeof(buf), &ret);
    if (st != 0 || ret != 20 || *(DWORD*)(buf + 8) != 8 || !bytes_eq(buf + 12, (const unsigned char*)hello, 8))
        test_fail("registry: get value failed\n", 19);
    ret = 0;
    st = NtQueryValueKey(child, &vn, 2, buf, 4, &ret);
    if (st != 0xC0000023u || ret != 20) test_fail("registry: query info length mismatch\n", 20);

    ret = 0;
    st = NtEnumerateValueKey(child, 0, 0, buf, sizeof(buf), &ret);
    if (st != 0 || ret != 30 || !u16_eq_ascii(buf + 12, 18, "TestValue"))
        test_fail("registry: enum custom value mismatch\n", 21);

    // Existing create succeeds with REG_OPENED_EXISTING_KEY.
    HANDLE again = 0;
    disp = 0;
    st = NtCreateKey(&again, 0x2001F, &coa, 0, 0, 0, &disp);
    if (st != 0 || disp != 2 || !again) test_fail("registry: existing create mismatch\n", 22);
    if (again) CloseHandle(again);

    // Rename the key, verify child protection, then delete values and key.
    childname[0] = L'r';
    USTR nn = wstr(childname);
    if (NtRenameKey(child, &nn) != 0) test_fail("registry: rename failed\n", 23);
    static WCHAR subname[] = L"sub";
    USTR subu = wstr(subname);
    OA suboa = {sizeof(OA), 0, child, &subu, 0x40, 0, 0, 0};
    HANDLE subh = 0;
    if (NtCreateKey(&subh, 0xf003f, &suboa, 0, 0, 0, &disp) != 0 || !subh)
        test_fail("registry: create child failed\n", 22);
    if (NtDeleteKey(child) != 0xC0000180u) test_fail("registry: delete parent with child status\n", 22);
    if (NtDeleteKey(subh) != 0) test_fail("registry: delete child key failed\n", 22);
    CloseHandle(subh);
    if (NtDeleteValueKey(child, &vn) != 0) test_fail("registry: delete value failed\n", 24);
    if (NtDeleteValueKey(child, &vn) != 0xC0000034u) test_fail("registry: delete missing value status\n", 25);
    // A value (but no child key) does not prevent deletion on real Windows.
    if (NtDeleteValueKey(child, &dn) != 0) test_fail("registry: delete dword failed\n", 27);
    if (NtDeleteKey(child) != 0) test_fail("registry: delete empty key failed\n", 28);
    CloseHandle(child);
    CloseHandle(parent);

    test_out("registry ok\n");
    ExitProcess(0);
}
