// Trusted test-only software device for ntemu's serialized driver service.
#include "protocol.h"

typedef unsigned char Byte;
typedef unsigned short Word;
typedef unsigned long Dword;
typedef struct Driver Driver;
typedef struct Device Device;
typedef struct Irp Irp;
typedef Dword (*Dispatch)(Device*, Irp*);

// Only the fields used here, at their x64 WDM offsets.
typedef struct {
    Word length, capacity;
    const Word* text;
} UnicodeString;

struct Driver {
    Byte header[8];
    Device* devices;
    Byte reserved[0x68 - 0x10];
    void (*unload)(Driver*);
    Dispatch major[28];
};
struct Device {
    Byte header[0x30];
    Dword flags;
};
typedef struct File {
    Byte header[0x40];
    struct File* related;
    Byte reserved[0x10];
    UnicodeString name;
} File;
typedef struct {
    Byte major;
    Byte reserved[7];
    union {
        Dword length;
        struct { Dword output, pad, input, pad2, code; } ioctl;
        void* storage[4];
    } parameters;
    Device* device;
    File* file;
    void *completion, *context;
} Stack;
struct Irp {
    Byte header[0x18];
    Byte* system_buffer;
    Byte list[16];
    Dword status;
    unsigned long long information;
    Byte reserved[0xb8 - 0x40];
    Stack* current;
    File* original;
    void* extension;
};
#define OFFSET(type, field, n) _Static_assert(__builtin_offsetof(type, field) == n, #field)
OFFSET(Driver, major, 0x70);
OFFSET(File, name, 0x58);
OFFSET(Stack, parameters.ioctl.code, 0x18);
OFFSET(Stack, file, 0x30);
OFFSET(Irp, status, 0x30);
OFFSET(Irp, current, 0xb8);
_Static_assert(sizeof(Irp) == 0xd0 && sizeof(Stack) == 0x48, "x64 IRP layout");

__declspec(dllimport) Dword IoCreateDevice(Driver*, Dword, UnicodeString*, Dword, Dword, Byte, Device**);
__declspec(dllimport) void IoDeleteDevice(Device*);
__declspec(dllimport) void IofCompleteRequest(Irp*, signed char);
__declspec(dllimport) Dword IoCreateSymbolicLink(UnicodeString*, UnicodeString*);
__declspec(dllimport) Dword IoDeleteSymbolicLink(UnicodeString*);
__declspec(dllimport) long long ObfReferenceObject(void*);

#define STRING(s) {sizeof(s) - 2, sizeof(s), s}
#ifdef SECOND_DRIVER
static UnicodeString name = STRING(SECOND_DEVICE_NAME);
static UnicodeString link = STRING(L"\\DosDevices\\" SECOND_DOS_ALIAS);
#else
static UnicodeString name = STRING(DEVICE_NAME);
static UnicodeString link = STRING(L"\\DosDevices\\" DOS_ALIAS);
#endif
static UnicodeString dynamic_link = STRING(L"\\GLOBAL??\\" DYNAMIC_ALIAS);
static UnicodeString dynamic_target = STRING(L"\\??\\" DOS_ALIAS);

enum { Create = 0, Close = 2, Read = 3, Write = 4, Control = 14, Cleanup = 18 };
enum { DO_BUFFERED_IO = 4, DO_DEVICE_INITIALIZING = 0x80 };
static Byte data[64 * 1024];
static Dword used;
static Word registry_path[128];
static Word registry_bytes;

static int valid_open(File* file) {
    if (!file->related) return !file->name.length;
    if (file->name.length != sizeof(CHILD_NAME) - 2) return 0;
    for (unsigned i = 0; i < file->name.length / 2; ++i)
        if (file->name.text[i] != CHILD_NAME[i]) return 0;
    return 1;
}

static Dword dispatch(Device* device, Irp* irp) {
    (void)device;
    Stack* stack = irp->current;
    Byte* buffer = irp->system_buffer;
    Dword status = 0, count = 0;
    switch (stack->major) {
    case Create:
        if (valid_open(stack->file)) count = 1; // FILE_OPENED
        else status = 0xc0000034; // STATUS_OBJECT_NAME_NOT_FOUND
        break;
    case Cleanup:
    case Close:
        break;
    case Write:
        count = stack->parameters.length;
        if (count > sizeof(data)) count = sizeof(data);
        for (Dword i = 0; i < count; ++i) data[i] = buffer[i];
        used = count;
        break;
    case Read:
        count = stack->parameters.length;
        if (count > used) count = used;
        for (Dword i = 0; i < count; ++i) buffer[i] = data[i];
        break;
    case Control:
        if (stack->parameters.ioctl.code == IOCTL_REGISTRY_PATH) {
            count = registry_bytes;
            if (count > stack->parameters.ioctl.output) count = stack->parameters.ioctl.output;
            for (Dword i = 0; i < count; ++i) buffer[i] = ((Byte*)registry_path)[i];
            break;
        }
        if (stack->parameters.ioctl.code == IOCTL_ALIAS_ADD) {
            status = IoCreateSymbolicLink(&dynamic_link, &dynamic_target);
            break;
        }
        if (stack->parameters.ioctl.code == IOCTL_ALIAS_REMOVE) {
            status = IoDeleteSymbolicLink(&dynamic_link);
            break;
        }
#ifdef SECOND_DRIVER
        // The host checks this argument and exits cleanly without a core dump.
        if (stack->parameters.ioctl.code == IOCTL_FAIL_HOST) ObfReferenceObject(0);
#endif
        if (stack->parameters.ioctl.code != IOCTL_TRANSFORM) {
            status = 0xc0000010; // STATUS_INVALID_DEVICE_REQUEST
            break;
        }
        count = stack->parameters.ioctl.input;
        if (count > stack->parameters.ioctl.output) count = stack->parameters.ioctl.output;
        for (Dword i = 0; i < count; ++i) buffer[i] ^= 0x5a;
        break;
    }
    irp->status = status;
    irp->information = count;
    IofCompleteRequest(irp, 0);
    return status;
}

static void unload(Driver* driver) {
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(driver->devices);
}

Dword DriverEntry(Driver* driver, UnicodeString* registry) {
    // RegistryPath belongs to the caller and is only valid during DriverEntry.
    if (registry && registry->length <= sizeof(registry_path)) {
        registry_bytes = registry->length;
        for (unsigned i = 0; i < registry_bytes / sizeof(Word); ++i) registry_path[i] = registry->text[i];
    }
    Device* device;
    Dword status = IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device);
    if (status) return status;
    status = IoCreateSymbolicLink(&link, &name);
    if (status) {
        IoDeleteDevice(device);
        return status;
    }
#ifdef SECOND_DRIVER
    static UnicodeString temporary = STRING(L"\\DosDevices\\" DELETED_ALIAS);
    status = IoCreateSymbolicLink(&temporary, &name);
    if (!status) status = IoDeleteSymbolicLink(&temporary);
    if (status) {
        unload(driver);
        return status;
    }
#endif
    driver->unload = unload;
    driver->major[Create] = driver->major[Cleanup] = driver->major[Close] = dispatch;
    driver->major[Read] = driver->major[Write] = driver->major[Control] = dispatch;
    device->flags = (device->flags | DO_BUFFERED_IO) & ~DO_DEVICE_INITIALIZING;
    return 0;
}
