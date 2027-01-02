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

#define CHECK(expr) do { if (!(expr)) test_fail(#expr " failed\n", 1); } while (0)

enum { Open = 1, Create = 2, Sync = 0x20, ReadWrite = 0x12019f, Pending = 0x103 };

static HANDLE open_device(HANDLE root, const WORD* path, DWORD access, DWORD disposition, DWORD options) {
    WORD bytes = 0;
    while (path[bytes / 2]) bytes += 2;
    Name name = {bytes, bytes + 2, path};
    Attributes attributes = {sizeof(attributes), root, &name, 0x40, 0, 0};
    IoStatus io = {Pending, 0};
    HANDLE file = 0;
    CHECK(NtCreateFile(&file, access, &attributes, &io, 0, 0, 7, disposition, options, 0, 0) == 0);
    CHECK(file && io.status == 0);
    return file;
}
