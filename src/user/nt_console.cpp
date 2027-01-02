#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

// Win11 USER32!ConsoleControl handles EndTask (7) via CSR 0x30401.
// win32kfull!NtUserConsoleControl only accepts classes 0..6.
NTSYS(NtUserConsoleControl) {
    const auto control = c.arg32(0);
    if (control > 6) return st::UNSUCCESSFUL;
    const auto buffer = c.arg(1);
    const auto size = c.arg32(2);
    if (!buffer || !size || size > 0x18) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if ((buffer & 1) || !vm.readable(buffer, size) || !vm.writable(buffer, size))
        return st::UNSUCCESSFUL;
    constexpr u32 sizes[] = {0, 8, 0x18, 0x18, 0x10, 0x10, 0x10};
    if (size != sizes[control]) return st::INVALID_PARAMETER;
    return st::NOT_SUPPORTED;
}

} // namespace
} // namespace nt
