// AMD64 kernel ABI. Opaque storage belongs to NT, never to the host's C++ state.
#pragma once
#include "nt.hpp"

namespace nt::driver {
struct Driver;
struct Device;
struct FileObject;
struct Irp;
using Initialize = NTSTATUS (__attribute__((ms_abi)) *)(Driver*, UnicodeString*);
using Dispatch = NTSTATUS (__attribute__((ms_abi)) *)(Device*, Irp*);
using Unload = void (__attribute__((ms_abi)) *)(Driver*);
using Cancel = void (__attribute__((ms_abi)) *)(Device*, Irp*);
using Completion = NTSTATUS (__attribute__((ms_abi)) *)(Device*, Irp*, void*);
using FastControl = u8 (__attribute__((ms_abi)) *)(FileObject*, u8, void*, u32, void*, u32,
                                                   u32, IoStatusBlock*, Device*);
struct FastIo {
    u32 size;
    u64 preceding[9];
    FastControl control;
};
static_assert(offsetof(FastIo, control) == 0x50);

struct Driver {
    u16 type, size;
    Device* devices;
    u32 flags;
    u64 start;
    u32 image_size;
    void *section, *extension;
    UnicodeString name;
    UnicodeString* hardware_database;
    FastIo* fast;
    Initialize init;
    void* start_io;
    Unload unload;
    Dispatch major[28];
};
static_assert(offsetof(Driver, major) == 0x70 && sizeof(Driver) == 0x150);

struct alignas(16) Device {
    u16 type, size;
    i32 references;
    Driver* driver;
    Device* next;
    Device* attached;
    Irp* current;
    void* timer;
    u32 flags, characteristics;
    void *vpb, *extension;
    u32 device_type;
    u8 stack_size;
    u8 opaque[0x150 - 0x4d];
};
static_assert(offsetof(Device, stack_size) == 0x4c && sizeof(Device) == 0x150);

struct FileObject {
    u16 type, size;
    Device* device;
    void *vpb, *context, *context2, *section, *cache_map;
    NTSTATUS final_status;
    FileObject* related;
    u8 locked, delete_pending, read, write, remove, shared_read, shared_write, shared_delete;
    u32 flags;
    UnicodeString name;
    u8 opaque[0xd8 - 0x68];
};
static_assert(offsetof(FileObject, context) == 0x18 && offsetof(FileObject, related) == 0x40 &&
              offsetof(FileObject, name) == 0x58);

struct AccessState {
    u64 operation;
    u32 flags, remaining, granted, original;
    u32 access_flags;
    void* client_token;
    u32 level;
    void *primary_token, *audit_id, *security_descriptor;
    u8 opaque[0xa0 - 0x48];
};
static_assert(offsetof(AccessState, security_descriptor) == 0x40);
struct SecurityContext {
    void* qos;
    AccessState* state;
    u32 desired, options;
};

enum Major : u8 { Create = 0, Close = 2, Read = 3, Write = 4, DeviceControl = 14, Cleanup = 18 };
struct StackLocation {
    u8 major, minor, flags, control;
    union {
        struct {
            SecurityContext* security;
            u32 options, pad;
            u16 attributes, share;
            u32 pad2, ea_length;
        } create;
        struct {
            u32 output_size, pad, input_size, pad2, code, pad3;
            void* type3_input;
        } ioctl;
        struct { u32 length; } stream;
    } parameters;
    Device* device;
    FileObject* file;
    Completion completion;
    void* context;
};
static_assert(offsetof(StackLocation, parameters.ioctl.code) == 0x18 &&
              offsetof(StackLocation, file) == 0x30 && sizeof(StackLocation) == 0x48);

struct Mdl {
    Mdl* next;
    u16 size, flags;
    void *process, *mapped, *start;
    u32 bytes, offset;
};
static_assert(sizeof(Mdl) == 0x30);
struct Irp {
    u16 type, size;
    Mdl* mdl;
    u32 flags;
    void* system_buffer;
    u64 thread_list[2];
    IoStatusBlock status;
    u8 mode, pending_returned, stack_count, location, cancel, cancel_irql, apc_environment, allocation_flags;
    IoStatusBlock* user_status;
    void* event;
    u64 asynchronous[2];
    Cancel cancel_routine;
    void* user_buffer;
    void* driver_context[4];
    void* thread;
    void* auxiliary;
    u64 list[2];
    StackLocation* current;
    FileObject* original_file;
    void* extension;
};
static_assert(offsetof(Irp, status) == 0x30 && offsetof(Irp, cancel_routine) == 0x68 &&
              offsetof(Irp, current) == 0xb8 && sizeof(Irp) == 0xd0);
} // namespace nt::driver
