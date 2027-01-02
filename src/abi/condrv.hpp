#pragma once
#include "nt.hpp"

// Windows 11 x64 ConDrv file interface. All addresses are relative to the
// issuing process. Process/object values after Connect are opaque server data.
namespace nt::condrv {
constexpr u32 ReadIo = 0x500006, CompleteIo = 0x50000b, ReadInput = 0x50000f,
              WriteOutput = 0x500013, IssueUserIo = 0x500016, SetServerInformation = 0x50001f,
              GetServerPid = 0x500023, AllowViaUiAccess = 0x500033, LaunchServer = 0x500037;

enum class Function : u32 { Connect = 1, Disconnect, Create, Close, Write, Read, User };
enum class ObjectType : u32 { CurrentInput = 1, CurrentOutput, NewOutput, Generic };

struct CreateObject {
    ObjectType type;
    u32 share, access;
};
struct Connection {
    u64 process, input, output;
};
// READ_IO appends a prefix of the logical input stream. READ_INPUT remains
// relative to byte zero of that stream, including bytes already delivered.
struct Descriptor {
    u64 id, process, object;
    Function function;
    u32 input_size, output_size, reserved;
};
struct Transfer {
    u64 data;
    u32 size, offset;
};
struct Operation {
    u64 id;
    Transfer transfer;
};
struct Complete {
    u64 id;
    NTSTATUS status;
    u32 reserved;
    u64 information;
    Transfer write;
};
struct UserIo {
    u64 handle;
    u32 inputs, outputs;
};
struct Buffer {
    u32 size, reserved;
    u64 data;
};
static_assert(sizeof(CreateObject) == 12 && offsetof(CreateObject, access) == 8);
static_assert(sizeof(Connection) == 0x18);
static_assert(sizeof(Descriptor) == 0x28 && offsetof(Descriptor, function) == 0x18 &&
              offsetof(Descriptor, output_size) == 0x20);
static_assert(sizeof(Operation) == 0x18 && offsetof(Transfer, offset) == 0xc);
static_assert(sizeof(Complete) == 0x28 && offsetof(Complete, information) == 0x10 &&
              offsetof(Complete, write) == 0x18);
static_assert(sizeof(UserIo) == 16 && sizeof(Buffer) == 16 && offsetof(Buffer, data) == 8);
} // namespace nt::condrv
