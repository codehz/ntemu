// Handle duplication (including server reference lifetime) and NtQueryObject classes.
#include "win.h"

typedef struct {
    WORD Length, MaximumLength;
    DWORD pad;
    unsigned short* Buffer;
} USTR;

typedef struct {
    DWORD Attributes, GrantedAccess, HandleCount, PointerCount, Reserved[10];
} OBJ_BASIC;

typedef DWORD (*PfnQueryObject)(HANDLE h, DWORD cls, void* buf, DWORD len, DWORD* ret);

static int u16_eq_ascii(const unsigned short* p, DWORD bytes, const char* s) {
    DWORD n = bytes / 2;
    DWORD i = 0;
    while (s[i]) {
        if (i >= n || p[i] != (unsigned short)(unsigned char)s[i]) return 0;
        ++i;
    }
    return i == n;
}

void mainCRTStartup(void) {
    void* ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) test_fail("object: ntdll missing\n", 1);
    PfnQueryObject query = (PfnQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    if (!query) test_fail("object: NtQueryObject missing\n", 2);
    HANDLE self = GetCurrentProcess();

    HANDLE ev = CreateEventA(0, 1, 0, 0);
    if (ev == INVALID_HANDLE_VALUE) test_fail("object: create event failed\n", 3);
    HANDLE dup = 0;
    if (!DuplicateHandle(self, ev, self, &dup, 0, 1, 2 /*DUPLICATE_SAME_ACCESS*/) || !dup)
        test_fail("object: duplicate failed\n", 4);

    SetEvent(ev);
    CloseHandle(ev);
    if (WaitForSingleObject(dup, 0) != WAIT_OBJECT_0)
        test_fail("object: duplicate lost lifetime\n", 5);

    unsigned long long storage[64];
    DWORD ret = 0;
    DWORD st = query(dup, 0, storage, sizeof(storage), &ret);
    OBJ_BASIC* basic = (OBJ_BASIC*)storage;
    if (st != 0 || ret < 0x38 || (basic->Attributes & 2) == 0 || basic->GrantedAccess == 0 ||
        basic->HandleCount < 1 || basic->PointerCount < 1)
        test_fail("object: basic query mismatch\n", 6);

    for (unsigned i = 0; i < 64; ++i) storage[i] = 0;
    ret = 0;
    st = query(dup, 2, storage, sizeof(storage), &ret);
    USTR* type = (USTR*)storage;
    if (st != 0 || ret < 0x68 || type->Length != 10 ||
        !u16_eq_ascii((unsigned short*)type->Buffer, type->Length, "Event"))
        test_fail("object: type query mismatch\n", 7);

    unsigned char flags[2] = {0, 0};
    ret = 0;
    st = query(dup, 4, flags, sizeof(flags), &ret);
    if (st != 0 || ret != 2 || flags[0] != 1 || flags[1] != 0)
        test_fail("object: handle flags mismatch\n", 8);

    // DUPLICATE_CLOSE_SOURCE drops the old handle and keeps the duplicated one usable.
    HANDLE moved = 0;
    if (!DuplicateHandle(self, dup, self, &moved, 0, 0, 1 | 2) || !moved)
        test_fail("object: close-source duplicate failed\n", 9);
    if (CloseHandle(dup)) test_fail("object: old handle still valid\n", 10);
    if (!SetEvent(moved)) test_fail("object: moved handle broken\n", 11);
    CloseHandle(moved);

    char path[600];
    test_sibling(path, sizeof(path), "nt-object-a.tmp");
    HANDLE file = CreateFileA(path, 0xC0000000, 7, 0, 2, 0, 0);
    if (file == INVALID_HANDLE_VALUE) test_fail("object: create file failed\n", 12);
    for (unsigned i = 0; i < 64; ++i) storage[i] = 0;
    ret = 0;
    st = query(file, 1, storage, sizeof(storage), &ret);
    USTR* name = (USTR*)storage;
    if (st != 0 || ret < 18 || name->Length < 2 || !name->Buffer)
        test_fail("object: name query mismatch\n", 13);
    for (unsigned i = 0; i < 64; ++i) storage[i] = 0;
    ret = 0;
    st = query(file, 2, storage, sizeof(storage), &ret);
    type = (USTR*)storage;
    if (st != 0 || type->Length != 8 ||
        !u16_eq_ascii((unsigned short*)type->Buffer, type->Length, "File"))
        test_fail("object: file type mismatch\n", 14);
    CloseHandle(file);
    DeleteFileA(path);

    ret = 0;
    if (query((void*)0x1234, 0, storage, sizeof(storage), &ret) != 0xC0000008u)
        test_fail("object: invalid handle status\n", 15);

    test_out("object ok\n");
    ExitProcess(0);
}
