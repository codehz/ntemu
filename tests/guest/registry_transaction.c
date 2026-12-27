#include "win.h"

typedef struct { WORD Length, MaximumLength; DWORD pad; unsigned short* Buffer; } USTR;
typedef struct { DWORD Length, pad; HANDLE Root; USTR* Name; DWORD Attributes, pad1; void* sd; void* qos; } OA;
typedef DWORD (*Begin)(HANDLE*, DWORD, OA*, DWORD);
typedef DWORD (*Finish)(HANDLE, DWORD);
typedef DWORD (*CreateTx)(HANDLE*, DWORD, OA*, DWORD, USTR*, DWORD, HANDLE, DWORD*);
typedef DWORD (*OpenTx)(HANDLE*, DWORD, OA*, HANDLE);
typedef DWORD (*OpenTxEx)(HANDLE*, DWORD, OA*, DWORD, HANDLE);
typedef DWORD (*SetInfo)(HANDLE, DWORD, const void*, DWORD);
typedef DWORD (*QueryInfo)(HANDLE, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*Open)(HANDLE*, DWORD, OA*);
typedef DWORD (*Set)(HANDLE, USTR*, DWORD, DWORD, const void*, DWORD);
typedef DWORD (*Query)(HANDLE, USTR*, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*Delete)(HANDLE);

#define STR(s) {sizeof(s) - 2, sizeof(s), 0, s}
#define CHECK(expr, msg) do { if (!(expr)) test_fail("registry_transaction: " msg "\n", __LINE__); } while (0)

static void check_value(Query query, HANDLE key, USTR* name, DWORD expected) {
    DWORD info[4], len;
    CHECK(!query(key, name, 2, info, sizeof(info), &len) && len == sizeof(info) &&
          info[1] == 4 && info[2] == sizeof(expected) && info[3] == expected, "wrong DWORD");
}

void mainCRTStartup(void) {
    HANDLE lib = GetModuleHandleA("ntdll.dll");
    Begin begin = (Begin)GetProcAddress(lib, "NtCreateRegistryTransaction");
    Finish commit = (Finish)GetProcAddress(lib, "NtCommitRegistryTransaction");
    Finish rollback = (Finish)GetProcAddress(lib, "NtRollbackRegistryTransaction");
    CreateTx create = (CreateTx)GetProcAddress(lib, "NtCreateKeyTransacted");
    OpenTx reopen = (OpenTx)GetProcAddress(lib, "NtOpenKeyTransacted");
    OpenTxEx reopen_ex = (OpenTxEx)GetProcAddress(lib, "NtOpenKeyTransactedEx");
    SetInfo set_info = (SetInfo)GetProcAddress(lib, "NtSetInformationKey");
    QueryInfo query_info = (QueryInfo)GetProcAddress(lib, "NtQueryKey");
    Open open = (Open)GetProcAddress(lib, "NtOpenKey");
    Set set = (Set)GetProcAddress(lib, "NtSetValueKey");
    Query query = (Query)GetProcAddress(lib, "NtQueryValueKey");
    Delete remove = (Delete)GetProcAddress(lib, "NtDeleteKey");
    CHECK(begin && commit && rollback && create && reopen && open && set && query && remove, "exports");
    CHECK(reopen_ex && set_info && query_info, "extended exports");

    USTR path = STR(L"\\Registry\\Machine\\Software\\NtEmuRegTransaction"), name = STR(L"Payload");
    OA oa = {sizeof(OA), 0, 0, &path, 0x40, 0, 0, 0};
    for (DWORD publish = 0; publish < 2; ++publish) {
        HANDLE tx, writer, reader, outside;
        DWORD disp, data = 0x12345678 + publish;
        CHECK(!begin(&tx, 0x02000000, 0, 0), "begin");
        CHECK(reopen(&reader, 1, &oa, 0) == 0xc0000008u, "null transaction");
        CHECK(!create(&writer, 0xf003f, &oa, 0, 0, 0, tx, &disp) && disp == 1, "create");
        CHECK(!set(writer, &name, 0, 4, &data, sizeof(data)), "set");
        CHECK(!reopen(&reader, 1, &oa, tx), "reopen in transaction");
        check_value(query, reader, &name, data);
        unsigned long long stamp = 132000000000000000ULL, basic[32];
        DWORD len;
        CHECK(set_info(reader, 0, &stamp, 8) == 0xc0000022u, "read-only timestamp write");
        CHECK(set_info(writer, 0, &stamp, 4) == 0xc0000004u, "short timestamp");
        CHECK(!set_info(writer, 0, &stamp, 8), "set timestamp");
        CHECK(CloseHandle(reader) && !reopen_ex(&reader, 1, &oa, 0, tx), "extended reopen");
        CHECK(!query_info(reader, 0, basic, sizeof(basic), &len) && basic[0] == stamp, "timestamp");
        CHECK(CloseHandle(reader) && CloseHandle(writer), "close transacted keys");
        CHECK(open(&outside, 1, &oa) == 0xc0000034u, "uncommitted key visible");
        if (!publish) {
            CHECK(!rollback(tx, 0), "rollback");
            CHECK(open(&outside, 1, &oa) == 0xc0000034u, "rolled back key visible");
        } else {
            CHECK(!commit(tx, 0), "commit");
            CHECK(!open(&outside, 0x10001, &oa), "committed key missing");
            check_value(query, outside, &name, data);
            CHECK(!query_info(outside, 0, basic, sizeof(basic), &len) && basic[0] == stamp, "committed timestamp");
            CHECK(!remove(outside) && CloseHandle(outside), "cleanup");
        }
        CHECK(CloseHandle(tx), "close transaction");
    }
    test_out("registry_transaction ok\n");
    ExitProcess(0);
}
