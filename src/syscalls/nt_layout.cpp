#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
constexpr u64 us = 0x04090409;
constexpr char16_t klid[] = u"00000409";
constexpr u16 name_bytes = sizeof(klid) - sizeof(char16_t);

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

NTSYS(NtUserGetKeyboardLayout) {
    auto tid = c.arg32(0);
    if (!tid || tid == t_self->tid) return us;
    for (const auto& p : client().list_processes()) {
        if (p.session_id != process().session_id) continue;
        if (std::ranges::find(p.threads, tid) != p.threads.end()) return us;
    }
    return fail(1444); // ERROR_INVALID_THREAD_ID
}

NTSYS(NtUserGetKeyboardLayoutList) {
    auto count = static_cast<i32>(c.arg32(0));
    if (count < 0) return fail(87);
    if (!count) return 1;
    if (!AddressSpace::get().writable(c.arg(1), sizeof(us))) return fail(998);
    std::memcpy(gp<void>(c.arg(1)), &us, sizeof(us));
    return 1;
}

NTSYS(NtUserGetKeyboardLayoutName) {
    auto& vm = AddressSpace::get();
    auto ptr = c.arg(0);
    if (!vm.readable(ptr, sizeof(UnicodeString)) || !vm.writable(ptr, sizeof(u16))) return fail(998);
    const auto name = *gp<UnicodeString>(ptr);
    if (name.MaximumLength < sizeof(klid)) return fail(122);
    if (!vm.writable(name.Buffer, sizeof(klid))) return fail(998);
    std::memcpy(gp<void>(name.Buffer), klid, sizeof(klid));
    gp<UnicodeString>(ptr)->Length = name_bytes;
    return 1;
}

NTSYS(NtUserActivateKeyboardLayout) {
    // HKL_PREV and HKL_NEXT both wrap to the only installed layout.
    auto hkl = c.arg(0);
    return hkl <= 1 || hkl == us ? us : fail(6);
}

NTSYS(NtUserSystemParametersInfo) {
    // USER32 consults the input language even if no keyboard DLL is installed.
    if (c.arg32(0) != 0x59) return fail(50); // SPI_GETDEFAULTINPUTLANG
    if (!AddressSpace::get().writable(c.arg(2), sizeof(us))) return fail(998);
    std::memcpy(gp<void>(c.arg(2)), &us, sizeof(us));
    return 1;
}

NTSYS(NtUserLoadKeyboardLayoutEx) {
    // USER32 passes the resolved KLID as a counted string in argument six.
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(5), sizeof(UnicodeString))) return fail(998);
    const auto name = *gp<UnicodeString>(c.arg(5));
    if (name.Length != name_bytes || name.MaximumLength < name.Length) return fail(87);
    if (!vm.readable(name.Buffer, name.Length)) return fail(998);
    if (std::memcmp(gp<void>(name.Buffer), klid, name_bytes)) return fail(2);
    return us;
}
} // namespace
} // namespace nt
