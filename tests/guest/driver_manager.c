#include "driver_nt.h"
#include "driver/protocol.h"

__declspec(dllimport) HANDLE CreateFileW(const WORD*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) DWORD NtOpenSymbolicLinkObject(HANDLE*, DWORD, Attributes*);
__declspec(dllimport) DWORD NtQuerySymbolicLinkObject(HANDLE, Name*, DWORD*);

#define PIPE_DISCONNECTED 0xc00000b0u
#define NAME_NOT_FOUND 0xc0000034u

static WORD bytes(const WORD* text) {
    WORD n = 0;
    while (text[n]) ++n;
    return n * sizeof(WORD);
}

static void check_link(const WORD* path, const WORD* expected) {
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

static void put(HANDLE file, DWORD value) {
    IoStatus io = {Pending, 0};
    CHECK(NtWriteFile(file, 0, 0, 0, &io, &value, sizeof(value), 0, 0) == 0);
    CHECK(io.status == 0 && io.information == sizeof(value));
}

static void expect(HANDLE file, DWORD expected) {
    DWORD value = 0;
    IoStatus io = {Pending, 0};
    CHECK(NtReadFile(file, 0, 0, 0, &io, &value, sizeof(value), 0, 0) == 0);
    CHECK(io.status == 0 && io.information == sizeof(value) && value == expected);
}

static DWORD alias_control(HANDLE file, DWORD code) {
    IoStatus io = {Pending, 0};
    return NtDeviceIoControlFile(file, 0, 0, 0, &io, code, 0, 0, 0, 0);
}

void mainCRTStartup(void) {
    // Open in lockstep: the two hosts allocate the same local device and file IDs.
    HANDLE a = CreateFileW(L"\\\\.\\" DOS_ALIAS, 0xc0000000, 7, 0, 3, 0, 0);
    CHECK(a && a != INVALID_HANDLE_VALUE);
    HANDLE b = open_device(0, L"\\??\\ntemupeerfiles", ReadWrite, Open, Sync);
    HANDLE child_a = open_device(a, CHILD_NAME, ReadWrite, Open, Sync);
    HANDLE child_b = open_device(b, CHILD_NAME, ReadWrite, Open, Sync);
    HANDLE direct_a = open_device(0, DEVICE_NAME, ReadWrite, Open, Sync);
    HANDLE direct_b = open_device(0, SECOND_DEVICE_NAME, ReadWrite, Open, Sync);

    check_link(L"\\??\\ntemufiles", DEVICE_NAME);
    check_link(L"\\??\\" SECOND_DOS_ALIAS, SECOND_DEVICE_NAME);
    check_link(L"\\??\\" DELETED_ALIAS, 0);
    CHECK(alias_control(a, IOCTL_ALIAS_ADD) == 0);
    CHECK(alias_control(b, IOCTL_ALIAS_ADD) == 0xc0000035u); // collision across hosts
    check_link(L"\\GLOBAL??\\" DYNAMIC_ALIAS, L"\\??\\" DOS_ALIAS);
    HANDLE live = open_device(0, L"\\DosDevices\\" DYNAMIC_ALIAS, ReadWrite, Open, Sync);
    CHECK(alias_control(a, IOCTL_ALIAS_REMOVE) == 0);
    check_link(L"\\??\\" DYNAMIC_ALIAS, 0);
    put(live, 0xabcd);
    expect(a, 0xabcd);
    CHECK(NtClose(live) == 0);
    put(a, 0x12345678);
    put(b, 0x87654321);
    expect(direct_a, 0x12345678);
    expect(direct_b, 0x87654321);
    put(child_a, 0xaaaa);
    put(child_b, 0xbbbb);
    expect(a, 0xaaaa);
    expect(b, 0xbbbb);

    IoStatus io = {Pending, 0};
    CHECK(NtDeviceIoControlFile(b, 0, 0, 0, &io, IOCTL_FAIL_HOST, 0, 0, 0, 0) == PIPE_DISCONNECTED);
    DWORD value;
    CHECK(NtReadFile(child_b, 0, 0, 0, &io, &value, sizeof(value), 0, 0) == PIPE_DISCONNECTED);
    CHECK(NtClose(child_b) == 0 && NtClose(direct_b) == 0 && NtClose(b) == 0);
    check_link(L"\\??\\" SECOND_DOS_ALIAS, 0);
    check_link(L"\\??\\" DOS_ALIAS, DEVICE_NAME);
    expect(child_a, 0xaaaa);
    put(direct_a, 0xfeed);
    expect(a, 0xfeed);
    CHECK(NtClose(child_a) == 0 && NtClose(direct_a) == 0 && NtClose(a) == 0);
    test_out("driver manager ok\n");
    ExitProcess(0);
}
