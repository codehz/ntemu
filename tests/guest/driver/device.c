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

enum { Create = 0, Close = 2, Read = 3, Write = 4, Control = 14, Cleanup = 18 };
enum { DO_BUFFERED_IO = 4, DO_DEVICE_INITIALIZING = 0x80 };
static Byte data[64 * 1024];
static Dword used;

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
    IoDeleteDevice(driver->devices);
}

Dword DriverEntry(Driver* driver, UnicodeString* registry) {
    (void)registry;
    static UnicodeString name = {sizeof(DEVICE_NAME) - 2, sizeof(DEVICE_NAME), DEVICE_NAME};
    Device* device;
    Dword status = IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device);
    if (status) return status;
    driver->unload = unload;
    driver->major[Create] = driver->major[Cleanup] = driver->major[Close] = dispatch;
    driver->major[Read] = driver->major[Write] = driver->major[Control] = dispatch;
    device->flags = (device->flags | DO_BUFFERED_IO) & ~DO_DEVICE_INITIALIZING;
    return 0;
}
