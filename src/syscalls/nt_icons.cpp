#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

// Win11 x64 USER32+0x618c: LR_SHARED lookup uses two counted strings
// (an ordinal lives in Buffer with zero length) and a 24-byte search key.
struct CursorSearch {
    u64 reserved;
    u32 type, width, height, flags;
};
static_assert(sizeof(CursorSearch) == 24);

NTSYS(NtUserFindExistingCursorIcon) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(UnicodeString)) || !vm.readable(c.arg(1), sizeof(UnicodeString)) ||
        !vm.readable(c.arg(2), sizeof(CursorSearch))) return 0;
    auto module = *gp<UnicodeString>(c.arg(0));
    auto name = *gp<UnicodeString>(c.arg(1));
    auto key = *gp<CursorSearch>(c.arg(2));
    // Non-system modules and named resources must miss so USER32 can
    // perform its own PE resource lookup instead of aliasing a stock image.
    constexpr char16_t system[] = u"USER32";
    if (name.Length || name.Buffer > 0xffff || key.width || key.height ||
        module.Length != sizeof(system) - sizeof(char16_t) || module.MaximumLength < module.Length ||
        !vm.readable(module.Buffer, module.Length) ||
        std::memcmp(gp<void>(module.Buffer), system, module.Length)) return 0;
    return client().system_icon(key.type, static_cast<u32>(name.Buffer));
}

NTSYS(NtUserDestroyCursor) {
    // DestroyCursor and DestroyIcon share the same public entry point.
    if (c.arg32(1) == 1 && client().destroy_cursor(c.arg(0))) return 1;
    *gp<u32>(t_self->teb + 0x68) = 1402; // ERROR_INVALID_CURSOR_HANDLE
    return 0;
}

}  // namespace
}  // namespace nt
