// Synchronize shared instances and probe isolated ones via actual key values.
#include "win.h"

typedef struct { WORD Length, MaximumLength; DWORD pad; WORD* Buffer; } USTR;
typedef struct { DWORD Length, pad; HANDLE Root; USTR* Name; DWORD Attributes, pad1; void* sd; void* qos; } OA;
typedef DWORD (*Create)(HANDLE*, DWORD, OA*, DWORD, USTR*, DWORD, DWORD*);
typedef DWORD (*Open)(HANDLE*, DWORD, OA*);
typedef DWORD (*Set)(HANDLE, USTR*, DWORD, DWORD, const void*, DWORD);
typedef DWORD (*Query)(HANDLE, USTR*, DWORD, void*, DWORD, DWORD*);
typedef WORD* (*CommandLine)(void);
#define STR(s) {sizeof(s) - 2, sizeof(s), 0, s}
#define CHECK(x) do { if (!(x)) test_fail("registry_cold: " #x "\n", __LINE__); } while (0)

static Set set;
static Query query;
static USTR name = STR(L"Stage");

static void put(HANDLE key, DWORD stage) {
    CHECK(!set(key, &name, 0, 4, &stage, sizeof(stage)));
}

static DWORD get(HANDLE key) {
    DWORD info[4], size;
    CHECK(!query(key, &name, 2, info, sizeof(info), &size));
    CHECK(size == sizeof(info) && info[1] == 4 && info[2] == 4);
    return info[3];
}

static void await_stage(HANDLE key, DWORD stage) {
    for (int i = 0; i < 600; ++i) {
        if (get(key) == stage) return;
        Sleep(25);
    }
    test_fail("registry_cold: stage timeout\n", 90);
}

// The logon environment must come from the remounted user hive. Check the
// per-user classes hive separately, without relying on HKCR's machine merge.
static void profile(HANDLE lib, Open open, WORD role) {
    typedef DWORD (*CurrentUser)(DWORD, HANDLE*);
    CurrentUser current = (CurrentUser)GetProcAddress(lib, "RtlOpenCurrentUser");
    HANDLE user, key;
    CHECK(current && !current(1, &user));
    USTR environment = STR(L"Environment");
    USTR variable = STR(L"NtemuColdProfile");
    USTR classes = STR(L"Software\\Classes");
    USTR marker = STR(L"NtemuColdClass");
    OA oa = {sizeof(OA), 0, user, &classes, 0x40, 0, 0, 0};
    WORD value[8];
    DWORD length = GetEnvironmentVariableW(variable.Buffer, value, 8);
    CHECK(!open(&key, 3, &oa));
    DWORD data = 73;
    if (role == 'D' || role == 'I') {
        DWORD info[4], bytes;
        DWORD status = query(key, &marker, 2, info, sizeof(info), &bytes);
        if (role == 'D') {
            CHECK(!status && bytes == sizeof(info) && info[1] == 4 && info[3] == data);
            CHECK(length == 2 && value[0] == 'o' && value[1] == 'k');
        } else {
            CHECK(status == 0xc0000034u && !length);
        }
    } else {
        CHECK(!length && !set(key, &marker, 0, 4, &data, sizeof(data)));
        CHECK(CloseHandle(key));
        oa.Name = &environment;
        CHECK(!open(&key, 2, &oa));
        CHECK(!set(key, &variable, 0, 1, L"ok", sizeof(L"ok")));
    }
    CHECK(CloseHandle(key) && CloseHandle(user));
}

void mainCRTStartup(void) {
    HANDLE lib = GetModuleHandleA("ntdll.dll");
    Create create = (Create)GetProcAddress(lib, "NtCreateKey");
    Open open = (Open)GetProcAddress(lib, "NtOpenKey");
    set = (Set)GetProcAddress(lib, "NtSetValueKey");
    query = (Query)GetProcAddress(lib, "NtQueryValueKey");
    CommandLine command = (CommandLine)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCommandLineW");
    CHECK(create && open && set && query && command);
    WORD* arg = command();
    while (*arg) ++arg;
    if (arg[-1] == '"') --arg;
    WORD role = arg[-1];
    if (role == 'A' || role == 'W' || role == 'D' || role == 'I') profile(lib, open, role);
    USTR path = STR(L"\\Registry\\Machine\\System\\NtEmuCold");
    USTR child = STR(L"Session");
    OA oa = {sizeof(OA), 0, 0, &path, 0x40, 0, 0, 0};
    HANDLE key, session;
    DWORD disposition;
    if (role == 'A' || role == 'W' || role == 'I') {
        CHECK(!create(&key, 0xf003f, &oa, 0, 0, 0, &disposition) && disposition == 1);
        if (role == 'W') {
            put(key, 2);
            test_out("written\n");
            ExitProcess(0);
        } else if (role == 'I') {
            DWORD info[4], size;
            CHECK(query(key, &name, 2, info, sizeof(info), &size) == 0xc0000034u);
            test_out("isolated\n");
            ExitProcess(0);
        }
    } else {
        CHECK(!open(&key, 3, &oa));
    }
    oa.Root = key;
    oa.Name = &child;
    if (role == 'A') {
        CHECK(!create(&session, 0xf003f, &oa, 0, 0, 1, &disposition) && disposition == 1);
        put(key, 1);
        put(session, 10);
        test_out("seeded\n");
        await_stage(key, 2);
        CHECK(get(session) == 20);
        test_out("updated\n");
    } else if (role == 'D') {
        CHECK(get(key) == 2);
        CHECK(open(&session, 1, &oa) == 0xc0000034u);
        test_out("recovered\n");
    } else {
        CHECK(!open(&session, 3, &oa));
        if (role == 'B') {
            CHECK(get(key) == 1 && get(session) == 10);
            put(session, 20);
            put(key, 2);
            await_stage(session, 30);
            test_out("released\n");
        } else {
            CHECK(role == 'C' && get(key) == 2 && get(session) == 20);
            put(session, 30);
            test_out("shared\n");
        }
    }
    ExitProcess(0);
}
