// Exercise the x64 native calling convention and variable-length information records.
#include "win.h"

typedef unsigned short WCHAR;
typedef struct { WORD Length, MaximumLength; DWORD pad; WCHAR* Buffer; } USTR;
typedef struct { DWORD Length, pad; HANDLE Root; USTR* Name; DWORD Attributes, pad1; void* sd; void* qos; } OA;
typedef struct { USTR* Name; DWORD Length, Offset, Type, pad; } ENTRY;
typedef DWORD (*Create)(HANDLE*, DWORD, OA*, DWORD, USTR*, DWORD, DWORD*);
typedef DWORD (*Open)(HANDLE*, DWORD, OA*);
typedef DWORD (*Delete)(HANDLE);
typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*SetValue)(HANDLE, USTR*, DWORD, DWORD, const void*, DWORD);
typedef DWORD (*QueryValue)(HANDLE, USTR*, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*EnumValue)(HANDLE, DWORD, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*Multiple)(HANDLE, ENTRY*, DWORD, void*, DWORD*, DWORD*);
__declspec(dllimport) HANDLE __stdcall LoadLibraryA(const char*);
typedef DWORD (*RegEnumValue)(HANDLE, DWORD, WCHAR*, DWORD*, DWORD*, DWORD*, void*, DWORD*);

#define STR(s) {sizeof(s) - 2, sizeof(s), 0, s}
#define CHECK(expr, msg) do { if (!(expr)) test_fail("registry_abi: " msg "\n", __LINE__); } while (0)
#define AV 0xc0000005u
#define OVERFLOW 0x80000005u
#define ALL 0xf003fu

static int matches(const WCHAR* p, USTR text) {
    for (unsigned i = 0; i < text.Length / 2; ++i)
        if (p[i] != text.Buffer[i]) return 0;
    return 1;
}

void mainCRTStartup(void) {
    HANDLE lib = GetModuleHandleA("ntdll.dll");
    Create create = (Create)GetProcAddress(lib, "NtCreateKey");
    Open open = (Open)GetProcAddress(lib, "NtOpenKey");
    Delete remove = (Delete)GetProcAddress(lib, "NtDeleteKey");
    Query query = (Query)GetProcAddress(lib, "NtQueryKey");
    SetValue set = (SetValue)GetProcAddress(lib, "NtSetValueKey");
    QueryValue value = (QueryValue)GetProcAddress(lib, "NtQueryValueKey");
    EnumValue enumerate = (EnumValue)GetProcAddress(lib, "NtEnumerateValueKey");
    Multiple multiple = (Multiple)GetProcAddress(lib, "NtQueryMultipleValueKey");
    CHECK(create && open && remove && query && set && value && enumerate && multiple, "missing exports");

    USTR path = STR(L"\\Registry\\Machine\\Software\\NtEmuAbi"), leaf = STR(L"NtEmuAbi"), cls = STR(L"abc");
    OA oa = {sizeof(OA), 0, 0, &path, 0x40, 0, 0, 0};
    HANDLE key = 0, second = 0;
    DWORD disp = 99, ret = 0;
    void* bad = (void*)0x100000001ull;
    CHECK(create(bad, ALL, &oa, 0, &cls, 1, &disp) == AV && disp == 99, "bad handle output");
    CHECK(create(&key, ALL, &oa, 0, &cls, 1, bad) == AV && !key, "bad disposition");
    CHECK(create(&key, ALL, &oa, 0, &cls, 4, &disp) == 0xc0000061u, "backup privilege");
    CHECK(!key && disp == 99 && open(&second, 1, &oa) == 0xc0000034u, "failed create mutated namespace");
    CHECK(!create(&key, ALL, &oa, 0, &cls, 1, &disp) && key && disp == 1, "class/options/disposition");
    CHECK(open(bad, 1, &oa) == AV, "bad open output");
    CHECK(!create(&second, 1, &oa, 0, 0, 1, 0) && second, "optional disposition");

    union { unsigned long long align; DWORD d[64]; unsigned char b[256]; } buf;
    CHECK(query(key, 1, buf.b, sizeof(buf), bad) == AV, "bad result pointer");
    CHECK(query(key, 1, bad, sizeof(buf), &ret) == AV, "bad query buffer");
    CHECK(!query(key, 1, buf.b, sizeof(buf), &ret) && ret == 24u + leaf.Length + cls.Length &&
          buf.d[3] == 24u + leaf.Length && buf.d[4] == cls.Length && buf.d[5] == leaf.Length &&
          matches((WCHAR*)(buf.b + 24), leaf) && matches((WCHAR*)(buf.b + buf.d[3]), cls), "node class");
    CHECK(!query(key, 2, buf.b, sizeof(buf), &ret) && ret == 44u + cls.Length && buf.d[3] == 44 &&
          buf.d[4] == cls.Length && matches((WCHAR*)(buf.b + 44), cls), "full class");
    buf.d[1] = 123;
    CHECK(query(key, 3, buf.b, 6, &ret) == OVERFLOW && ret == path.Length + 4u &&
          buf.d[0] == path.Length && buf.d[1] == 123, "name overflow");

    USTR name = STR(L"Odd"), other = STR(L"D");
    unsigned char byte = 0x75;
    DWORD data = 0x12345678;
    CHECK(set(second, &name, 0, 3, &byte, 1) == 0xc0000022u, "read-only handle");
    CHECK(!set(key, &name, 0, 3, &byte, 1) && !set(key, &other, 0, 4, &data, 4), "set values");
    CHECK(value(second, &name, 1, buf.b, sizeof(buf), bad) == AV, "bad value length output");
    CHECK(!value(second, &name, 1, buf.b, sizeof(buf), &ret) && ret == 33 && buf.d[1] == 3 &&
          buf.d[2] == 32 && buf.d[3] == 1 && buf.d[4] == 6 && matches((WCHAR*)(buf.b + 20), name) &&
          !buf.b[26] && !buf.b[27] && !buf.d[7] && buf.b[32] == byte, "full value alignment");
    CHECK(!value(key, &name, 3, buf.b, sizeof(buf), &ret) && ret == 33 && buf.d[2] == 32 &&
          buf.b[32] == byte, "full align64");
    CHECK(!value(key, &name, 4, buf.b, sizeof(buf), &ret) && ret == 9 && buf.d[0] == 3 &&
          buf.d[1] == 1 && buf.b[8] == byte, "partial align64");

    // Win11 x64: query and enumeration have identical short-buffer boundaries.
    static const DWORD header[] = {12, 20, 12, 20, 8};
    static const DWORD needed[] = {18, 33, 13, 33, 9};
    for (DWORD c = 0; c < 5; ++c) {
        for (DWORD indexed = 0; indexed <= 1; ++indexed) {
            buf.d[0] = ret = 0xcccccccc;
            if (indexed && c >= 3) {
                CHECK(enumerate(key, 0, c, buf.b, sizeof(buf), &ret) == 0xc000000du &&
                      ret == 0xcccccccc && buf.d[0] == ret, "invalid enumeration class");
                continue;
            }
            for (DWORD n = header[c] - 1; n <= needed[c]; ++n) {
                for (DWORD j = 0; j <= needed[c]; ++j) buf.b[j] = 0xcc;
                DWORD status = indexed ? enumerate(key, 0, c, buf.b, n, &ret) : value(key, &name, c, buf.b, n, &ret);
                CHECK(ret == needed[c] && buf.b[n] == 0xcc, "value size and write boundary");
                if (n < header[c]) {
                    CHECK(status == 0xc0000023u && buf.d[0] == 0xcccccccc, "short value header");
                    continue;
                }
                CHECK(status == (n == needed[c] ? 0 : OVERFLOW) && buf.d[c == 4 ? 0 : 1] == 3, "value prefix");
                if (c == 0 || c == 1 || c == 3) {
                    CHECK(buf.d[header[c] / 4 - 1] == 6, "untruncated name length");
                    if (n == header[c] + 3)
                        CHECK(buf.b[n - 3] == 'O' && !buf.b[n - 2] && !buf.b[n - 1], "split name WCHAR");
                }
            }
        }
    }
    CHECK(enumerate(key, 1, 1, buf.b, 25, &ret) == OVERFLOW && ret == 28 && buf.d[2] == 24 &&
          buf.d[3] == 4 && buf.b[24] == 0x78, "partial full value data");
    CHECK(enumerate(key, 1, 2, buf.b, 13, &ret) == OVERFLOW && ret == 16 && buf.b[12] == 0x78,
          "partial enumeration data");

    // Exercise the Win32 wrapper with data larger than its initial native buffer.
    HANDLE advapi = LoadLibraryA("advapi32.dll");
    RegEnumValue enum_w = (RegEnumValue)GetProcAddress(advapi, "RegEnumValueW");
    static unsigned char large[4096];
    USTR large_name = STR(L"Large");
    large[sizeof(large) - 1] = 0x75;
    CHECK(enum_w && !set(key, &large_name, 0, 3, large, sizeof(large)), "large value");
    WCHAR label[16];
    DWORD chars = 16, size = 0, type = 0;
    CHECK(!enum_w(key, 2, label, &chars, 0, &type, 0, &size) && chars == 5 && !label[5] &&
          matches(label, large_name) && type == 3 && size == sizeof(large), "enumerate name and size");
    chars = 16;
    size = sizeof(buf);
    CHECK(enum_w(key, 2, label, &chars, 0, &type, buf.b, &size) == 234 && size == sizeof(large),
          "enumerate ERROR_MORE_DATA");
    chars = 16;
    large[sizeof(large) - 1] = 0;
    CHECK(!enum_w(key, 2, label, &chars, 0, &type, large, &size) && size == sizeof(large) &&
          large[sizeof(large) - 1] == 0x75, "enumerate with reported size");

    ENTRY entries[2] = {{&name, 99, 99, 99, 0}, {&other, 99, 99, 99, 0}};
    DWORD len = 7;
    buf.d[0] = 0xffffffffu;
    CHECK(multiple(key, entries, 2, buf.b, bad, &ret) == AV, "bad in/out length");
    CHECK(multiple(key, entries, 2, buf.b, &len, bad) == AV, "bad required length");
    CHECK(multiple(key, entries, 2, buf.b, &len, &ret) == OVERFLOW && ret == 8 &&
          entries[0].Length == 99 && entries[1].Offset == 99 && buf.d[0] == 0xffffffffu, "multiple overflow");
    len = sizeof(buf);
    CHECK(!multiple(key, entries, 2, buf.b, &len, &ret) && len == 8 && ret == 8 &&
          entries[0].Length == 1 && entries[0].Offset == 0 && entries[0].Type == 3 &&
          entries[1].Length == 4 && entries[1].Offset == 4 && entries[1].Type == 4 &&
          buf.d[0] == byte && buf.d[1] == data, "multiple layout");
    CHECK(CloseHandle(second) && !remove(key) && CloseHandle(key), "cleanup");
    test_out("registry_abi ok\n");
    ExitProcess(0);
}
