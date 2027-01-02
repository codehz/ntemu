#pragma once
#include "win.h"

typedef struct {
    DWORD status;
    ULONG_PTR information;
} IoStatus;

typedef struct {
    WORD length, capacity;
    const WORD* text;
} Name;

typedef struct {
    DWORD size;
    HANDLE root;
    Name* name;
    DWORD attributes;
    void *security, *qos;
} Attributes;

__declspec(dllimport) DWORD NtCreateFile(HANDLE*, DWORD, Attributes*, IoStatus*, void*, DWORD, DWORD,
                                        DWORD, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtClose(HANDLE);
__declspec(dllimport) DWORD NtReadFile(HANDLE, HANDLE, void*, void*, IoStatus*, void*, DWORD, void*, void*);
__declspec(dllimport) DWORD NtWriteFile(HANDLE, HANDLE, void*, void*, IoStatus*, const void*, DWORD, void*, void*);
__declspec(dllimport) DWORD NtDeviceIoControlFile(HANDLE, HANDLE, void*, void*, IoStatus*, DWORD,
                                                 const void*, DWORD, void*, DWORD);
__declspec(dllimport) DWORD NtCancelIoFileEx(HANDLE, IoStatus*, IoStatus*);
__declspec(dllimport) DWORD NtOpenSymbolicLinkObject(HANDLE*, DWORD, Attributes*);
__declspec(dllimport) DWORD NtQuerySymbolicLinkObject(HANDLE, Name*, DWORD*);

#define CHECK(expr) do { if (!(expr)) test_fail(#expr " failed\n", 1); } while (0)

enum { Open = 1, Create = 2, Sync = 0x20, ReadWrite = 0x12019f, Pending = 0x103 };

#define NAME_NOT_FOUND 0xc0000034u

static WORD bytes(const WORD* text) {
    WORD n = 0;
    while (text[n]) ++n;
    return n * sizeof(WORD);
}

static inline void check_link(const WORD* path, const WORD* expected) {
    WORD size = bytes(path);
    Name name = {size, size + 2, path};
    Attributes attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    HANDLE link = 0;
    DWORD status = NtOpenSymbolicLinkObject(&link, 1, &attributes);
    if (!expected) {
        CHECK(status == NAME_NOT_FOUND);
        return;
    }
    CHECK(status == 0 && link);
    WORD buffer[64];
    Name target = {0, sizeof(buffer), buffer};
    DWORD required = 0;
    CHECK(NtQuerySymbolicLinkObject(link, &target, &required) == 0);
    CHECK(target.length == bytes(expected) && required == target.length + sizeof(WORD));
    for (DWORD i = 0; i < required / sizeof(WORD); ++i) CHECK(buffer[i] == expected[i]);
    CHECK(NtClose(link) == 0);
}

static inline void put(HANDLE file, DWORD value) {
    IoStatus io = {Pending, 0};
    CHECK(NtWriteFile(file, 0, 0, 0, &io, &value, sizeof(value), 0, 0) == 0);
    CHECK(io.status == 0 && io.information == sizeof(value));
}

static inline void expect(HANDLE file, DWORD expected) {
    DWORD value = 0;
    IoStatus io = {Pending, 0};
    CHECK(NtReadFile(file, 0, 0, 0, &io, &value, sizeof(value), 0, 0) == 0);
    CHECK(io.status == 0 && io.information == sizeof(value) && value == expected);
}

static HANDLE open_device(HANDLE root, const WORD* path, DWORD access, DWORD disposition, DWORD options) {
    WORD size = bytes(path);
    Name name = {size, size + 2, path};
    Attributes attributes = {sizeof(attributes), root, &name, 0x40, 0, 0};
    IoStatus io = {Pending, 0};
    HANDLE file = 0;
    CHECK(NtCreateFile(&file, access, &attributes, &io, 0, 0, 7, disposition, options, 0, 0) == 0);
    CHECK(file && io.status == 0);
    return file;
}
