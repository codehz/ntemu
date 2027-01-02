#include "driver_nt.h"
#include "driver/protocol.h"

__declspec(dllimport) DWORD NtCreateKey(HANDLE*, DWORD, Attributes*, DWORD, Name*, DWORD, DWORD*);
__declspec(dllimport) DWORD NtSetValueKey(HANDLE, Name*, DWORD, DWORD, const void*, DWORD);
__declspec(dllimport) DWORD NtDeleteKey(HANDLE);
__declspec(dllimport) DWORD NtLoadDriver(Name*);
__declspec(dllimport) DWORD NtUnloadDriver(Name*);
__declspec(dllimport) DWORD RtlAdjustPrivilege(DWORD, BYTE, BYTE, BYTE*);
__declspec(dllimport) BYTE RtlEqualUnicodeString(const Name*, const Name*, BYTE);

#define PRIVILEGE_NOT_HELD 0xc0000061u
#define DRIVER_BLOCKED 0xc000036bu
#define NOT_SUPPORTED 0xc00000bbu
#define IMAGE_ALREADY_LOADED 0xc000010eu
#define DEVICE_BUSY 0x80000011u
#define ALIAS_PATH L"\\??\\" DOS_ALIAS
#define IMAGE_PATH L"\\SystemRoot\\System32\\drivers\\driver_files.sys"

enum { LoadDriverPrivilege = 10, RegSz = 1, RegDword = 4, KernelDriver = 1, Demand = 3, Disabled = 4 };

static Name name_of(const WORD* text) {
    WORD length = bytes(text);
    return (Name){length, length + sizeof(WORD), text};
}

static void set_dword(HANDLE key, const WORD* field, DWORD value) {
    Name name = name_of(field);
    CHECK(NtSetValueKey(key, &name, 0, RegDword, &value, sizeof(value)) == 0);
}

static void set_image(HANDLE key, const WORD* path) {
    Name name = name_of(L"ImagePath");
    CHECK(NtSetValueKey(key, &name, 0, RegSz, path, bytes(path) + sizeof(WORD)) == 0);
}

static void check_absent(void) {
    check_link(ALIAS_PATH, 0);
    Name name = name_of(DEVICE_NAME);
    Attributes attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    IoStatus io = {Pending, 0};
    HANDLE file = 0;
    DWORD status = NtCreateFile(&file, ReadWrite, &attributes, &io, 0, 0, 7, Open, Sync, 0, 0);
    CHECK(status == NAME_NOT_FOUND || status == 0xc000003au); // Missing leaf or parent directory.
}

static void install_image(const char* target) {
    char source[600];
    test_sibling(source, sizeof(source), "driver_files.sys");
    HANDLE in = CreateFileA(source, 0x80000000, 7, 0, 3, 0, 0);
    HANDLE out = CreateFileA(target, 0x40000000, 0, 0, 1, 0, 0);
    CHECK(in != INVALID_HANDLE_VALUE && out != INVALID_HANDLE_VALUE);
    static BYTE data[16384];
    DWORD n, written;
    for (;;) {
        CHECK(ReadFile(in, data, sizeof(data), &n, 0));
        if (!n) break;
        CHECK(WriteFile(out, data, n, &written, 0) && written == n);
    }
    CHECK(CloseHandle(out) && CloseHandle(in));
}

static void exercise(Name* service, DWORD value) {
    CHECK(NtLoadDriver(service) == 0);
    CHECK(NtLoadDriver(service) == IMAGE_ALREADY_LOADED);
    check_link(ALIAS_PATH, DEVICE_NAME);
    HANDLE direct = open_device(0, DEVICE_NAME, ReadWrite, Open, Sync);
    HANDLE alias = open_device(0, ALIAS_PATH, ReadWrite, Open, Sync);

    // DriverEntry must receive the service key, not a key derived from driver_files.sys.
    WORD buffer[128];
    IoStatus io = {Pending, 0};
    CHECK(NtDeviceIoControlFile(direct, 0, 0, 0, &io, IOCTL_REGISTRY_PATH, 0, 0, buffer, sizeof(buffer)) == 0);
    CHECK(io.status == 0 && io.information == service->length);
    Name registry = {service->length, sizeof(buffer), buffer};
    CHECK(RtlEqualUnicodeString(&registry, service, 1));

    put(direct, value);
    CHECK(NtClose(direct) == 0);
    CHECK(NtUnloadDriver(service) == DEVICE_BUSY);
    expect(alias, value);
    CHECK(NtClose(alias) == 0);
    CHECK(NtUnloadDriver(service) == 0);
    check_absent();
    CHECK(NtUnloadDriver(service) == NAME_NOT_FOUND);
}

void mainCRTStartup(void) {
    Name service = name_of(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\NtemuDemand");
    Attributes attributes = {sizeof(attributes), 0, &service, 0x40, 0, 0};
    HANDLE key = 0;
    DWORD disposition = 0;
    CHECK(NtCreateKey(&key, 0x10002, &attributes, 0, 0, 1, &disposition) == 0); // Volatile, DELETE | KEY_SET_VALUE.
    CHECK(key && disposition == 1);
    set_dword(key, L"Type", KernelDriver);
    set_dword(key, L"Start", Demand);
    set_image(key, IMAGE_PATH);
    check_absent();
    CHECK(NtLoadDriver(&service) == PRIVILEGE_NOT_HELD);
    CHECK(NtUnloadDriver(&service) == PRIVILEGE_NOT_HELD);
    BYTE previous = 0;
    CHECK(RtlAdjustPrivilege(LoadDriverPrivilege, 1, 0, &previous) == 0 && !previous);

    set_dword(key, L"Start", Disabled);
    CHECK(NtLoadDriver(&service) == DRIVER_BLOCKED);
    set_dword(key, L"Start", Demand);
    set_dword(key, L"Type", 0x10); // SERVICE_WIN32_OWN_PROCESS
    CHECK(NtLoadDriver(&service) == NOT_SUPPORTED);
    set_dword(key, L"Type", KernelDriver);
    CHECK(NtLoadDriver(&service) == NAME_NOT_FOUND);
    check_absent();
    const char* installed = "C:\\Windows\\System32\\drivers\\driver_files.sys";
    install_image(installed);
    exercise(&service, 0x12345678);
    CHECK(MoveFileExA(installed, "C:\\driver_files.sys", 0));
    CHECK(NtLoadDriver(&service) == NAME_NOT_FOUND);
    set_image(key, L"\\??\\C:\\DRIVER_FILES.SYS");
    exercise(&service, 0x87654321);
    CHECK(DeleteFileA("C:\\driver_files.sys"));
    CHECK(RtlAdjustPrivilege(LoadDriverPrivilege, 0, 0, &previous) == 0 && previous);
    CHECK(NtDeleteKey(key) == 0);
    CHECK(NtClose(key) == 0);
    test_out("driver service ok\n");
    ExitProcess(0);
}
