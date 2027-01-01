#include "win.h"
#include "current_sid.h"

typedef struct { WORD len, cap; DWORD pad; WORD* buf; } Unicode;
typedef struct { DWORD size, pad; HANDLE root; Unicode* name; DWORD flags, pad2; void *sd, *qos; } Attr;
typedef DWORD (*Create)(HANDLE*, DWORD, Attr*, DWORD, Unicode*, DWORD, DWORD*);
typedef DWORD (*Open)(HANDLE*, DWORD, Attr*);
typedef DWORD (*Delete)(HANDLE);
typedef DWORD (*Query)(HANDLE, DWORD, void*, DWORD, DWORD*);
typedef DWORD (*Set)(HANDLE, DWORD, void*);
#define CHECK(x) do { if (!(x)) test_fail("registry_security: " #x "\n", __LINE__); } while (0)

void mainCRTStartup(void) {
    void* dll = GetModuleHandleA("ntdll.dll");
    Create create = (Create)GetProcAddress(dll, "NtCreateKey");
    Open open = (Open)GetProcAddress(dll, "NtOpenKey");
    Delete del = (Delete)GetProcAddress(dll, "NtDeleteKey");
    Query query = (Query)GetProcAddress(dll, "NtQuerySecurityObject");
    Set set = (Set)GetProcAddress(dll, "NtSetSecurityObject");
    CHECK(create && open && del && query && set);
    WORD path[128];
    WORD path_len = current_user_path(path, 128, L"\\Registry\\User\\", L"\\NtemuSecurity");
    static WORD sub[] = L"Child";
    Unicode name = {2 * path_len, sizeof(path), 0, path};
    Unicode child = {sizeof(sub)-2, sizeof(sub), 0, sub};
    Attr oa = {sizeof(Attr), 0, 0, &name, 64, 0, 0, 0};
    HANDLE h, k, limited;
    DWORD n, buf[128];
    // The desktop logon must not write either service account's HKCU.
    static WORD profiles[][48] = {L"\\Registry\\User\\S-1-5-19\\Software", L"\\Registry\\User\\S-1-5-20\\Software"};
    for (int i = 0; i < 2; ++i) {
        Unicode service = {0, sizeof(profiles[i]), 0, profiles[i]};
        while (service.buf[service.len / 2]) service.len += 2;
        Attr profile = {sizeof(Attr), 0, 0, &service, 64, 0, 0, 0};
        CHECK(open(&limited, 2, &profile) == 0xc0000022);
    }
    CHECK(!create(&h, 0xf003f, &oa, 0, 0, 1, 0));
    CHECK(query(h, 7, 0, 0, &n) == 0xc0000023 && n <= sizeof(buf));
    CHECK(!query(h, 7, buf, n, &n));
    CHECK(buf[1] && buf[2] && !buf[3] && buf[4]);
    CHECK(!open(&limited, 1, &oa));
    CHECK(query(limited, 4, buf, sizeof(buf), &n) == 0xc0000022);
    CHECK(set(limited, 4, buf) == 0xc0000022);
    CloseHandle(limited);
    // RtlCreateAndSetSD can include a DWORD of padding after an ACE SID.
    DWORD padded[] = {0x80040001,0,0,0,20, 0x00380002,2,
                      0x00180001,2,0x101,0x01000000,0,0,
                      0x00180000,3,0x101,0x01000000,0,0};
    CHECK(!set(h, 4, padded));
    CHECK(!open(&limited, 1, &oa) && CloseHandle(limited));
    CHECK(open(&limited, 2, &oa) == 0xc0000022);
    // Conditional grants must not invalidate unrelated ordinary grants.
    DWORD conditional[] = {0x80040001,0,0,0,20, 0x00340002,2,
                           0x00180009,2,0x101,0x01000000,0,0x78747261,
                           0x00140000,1,0x101,0x01000000,0};
    CHECK(!set(h, 4, conditional));
    CHECK(!open(&limited, 1, &oa));
    CloseHandle(limited);
    CHECK(open(&limited, 2, &oa) == 0xc0000022);
    conditional[7] = 0x0018000a;
    CHECK(set(h, 4, conditional) != 0);
    // Container-inherit: deny Everyone SET_VALUE, then allow all other rights.
    DWORD sd[] = {0x80040001,0,0,0,20, 0x00300002,2,
                  0x00140201,2,0x101,0x01000000,0,
                  0x00140200,0xf003f,0x101,0x01000000,0};
    CHECK(!set(h, 4, sd));
    CHECK(open(&limited, 2, &oa) == 0xc0000022);
    oa.root = h;
    oa.name = &child;
    CHECK(!create(&k, 0x30001, &oa, 0, 0, 1, 0));
    CHECK(!query(k, 4, buf, sizeof(buf), &n));
    CHECK(!buf[1] && !buf[2] && buf[4] == 20 && (buf[7] & 0x1000));
    CHECK(open(&limited, 2, &oa) == 0xc0000022);
    CHECK(!del(k));
    CloseHandle(k);
    sd[6] = 3;
    CHECK(set(h, 4, sd) != 0);
    CHECK(!del(h));
    CloseHandle(h);
    test_out("registry_security ok\n");
    ExitProcess(0);
}
