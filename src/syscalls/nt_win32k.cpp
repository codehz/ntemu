#include "boot.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

// The USER thread attachment is lazy. A console thread has no windows or input queue.
NTSYS(NtUserGetThreadState) {
    if (c.arg32(0) != 0x0e) return 0;
    auto& info = *gp<u64>(t_self->teb + 0x78);  // TEB.Win32ThreadInfo
    if (!info) info = t_self->teb + 0x800;  // opaque identity backed by TEB.Win32ClientInfo
    return info;
}

NTSYS(NtGdiInit2) {
    // gdi32full requires DC_BRUSH and DC_PEN even for non-graphical processes.
    auto& table = *gp<u64>(process().peb + 0xf8);  // PEB.GdiSharedHandleTable
    if (!table) {
        // GDI_SHARED_MEMORY includes session metadata after the handle entries.
        // Win11 gdi32full reads the batch configuration at offset 0x180094.
        constexpr u64 entries = 0x10000 * 0x18;
        u64 addr = 0, bytes = entries + kPage;
        auto& vm = AddressSpace::get();
        if (!ok(vm.allocate(addr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        auto stock = [addr](u32 id, u16 type) {
            // Stock bit and full object type form the handle's upper word.
            u16 unique = 0x80 | type;
            u64 entry = addr + id * 0x18;
            *gp<u16>(entry + 0xc) = unique;
            *gp<u8>(entry + 0xe) = type & 0x1f;
            *gp<u64>(addr + entries + 0xb0 + id * 8) = (u64(unique) << 16) | id;
        };
        stock(18, 0x10);  // DC_BRUSH
        stock(19, 0x30);  // DC_PEN
        u32 old;
        if (!ok(vm.protect(addr, bytes, PAGE_READONLY, old))) {
            bytes = 0;
            vm.free(addr, bytes, MEM_RELEASE);
            return 0;
        }
        table = addr;
    }
    return table;
}

}  // namespace

}  // namespace nt
