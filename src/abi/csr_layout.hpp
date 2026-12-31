#pragma once
#include "nt.hpp"

// Current Win11 x64 profile. Reported OS build does not identify individual DLL revisions.
namespace nt {
inline constexpr u64 csr_section_size = 0x10000;
namespace csr_layout {
constexpr u64 kSharedSize = csr_section_size;
constexpr u16 kMaxMessage = 0x3B8;
constexpr u64 kServerBase = 0x7FF000000000ull;  // where the shared section is "in the server"

// PORT_MESSAGE (64-bit) followed by the CSR API header.
namespace msg {
constexpr u64 DataLength = 0x00;   // u16
constexpr u64 TotalLength = 0x02;  // u16
constexpr u64 Type = 0x04;         // u16
constexpr u64 ApiNumber = 0x30;    // u32: server dll index << 16 | api
constexpr u64 ReturnValue = 0x34;  // NTSTATUS
constexpr u64 Data = 0x40;         // API-specific body
}  // namespace msg

constexpr u16 kLpcReply = 2;
namespace base_data {
constexpr u64 Size = 0x1000, Root = 0, System = 0x10, Objects = 0x20;
constexpr u64 Major = 0x30, Minor = 0x32, Build = 0x34;
constexpr u64 IniMapping = 0x170, Unknown9c8 = 0x9C8, Self = 0x9E8;
static_assert(Self + sizeof(u64) <= Size);
}
namespace user_connect {
constexpr u32 Size = 0x248, Server = 8, Entries = 16, EntrySize = 24, Display = 32, Delta = 40;
constexpr u32 Controls = 0x30, FirstFn = 0x29a, MaskStride = 16;
constexpr u32 DefMax = 0x220, DefMessages = 0x228, ClientMessages = 0x238;
static_assert(Controls + 31 * MaskStride == DefMax && ClientMessages + 8 <= Size);
}

// Win11 x64 kernel32!CreateActCtxWWorker; the result is indirect.
struct SxsInput {
    u16 format;
    u8 kind;
    u8 reserved[5];
    UnicodeString path;
    u64 file, section, address, size;
};
static_assert(sizeof(SxsInput) == 0x38);
struct SxsRequest {
    u32 flags;
    u16 architecture, reserved;
    UnicodeString languages;
    SxsInput manifest, config;
    UnicodeString directory, application;
    u64 reserved2, resource, output;
};
static_assert(offsetof(SxsRequest, output) == 0xb8);
} // namespace csr_layout
} // namespace nt
