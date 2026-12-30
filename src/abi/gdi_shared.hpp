#pragma once
#include "nt.hpp"

// Current Win11 x64 profile. Reported OS build does not identify individual DLL revisions.
namespace nt::gdi_table {
// Win11 x64 GDI_HANDLE_ENTRY.
struct Entry {
    u64 object;
    u32 owner;
    u16 unique;
    u8 type, flags;
    u64 encoded;
};
static_assert(sizeof(Entry) == 24);
constexpr u32 slots = 65536;
constexpr u32 session_start = 0xc000;
constexpr u64 metadata = slots * sizeof(Entry);
} // namespace nt::gdi_table
