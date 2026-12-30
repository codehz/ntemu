#include "abi/environment.hpp"
#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

NTSYS(NtUserRegisterWindowMessage) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(UnicodeString))) return fail(998);
    auto us = *gp<UnicodeString>(c.arg(0));
    if (!us.Length || us.Length > 510 || us.Length % 2 || us.Length > us.MaximumLength) return fail(87);
    if (!vm.readable(us.Buffer, us.Length)) return fail(998);
    u16 id = 0;
    auto status = client().register_window_message({gp<char16_t>(us.Buffer), us.Length / 2u}, id);
    return ok(status) ? id : fail(status == st::NO_MEMORY ? 8 : 87);
}

NTSYS(NtUserGetAtomName) {
    auto& vm = AddressSpace::get();
    auto ptr = c.arg(1);
    if (!vm.readable(ptr, sizeof(UnicodeString)) || !vm.writable(ptr, sizeof(u16))) return fail(998);
    auto us = *gp<UnicodeString>(ptr);
    if (us.MaximumLength < 2) return fail(122);
    std::u16string name;
    if (!ok(client().query_atom(c.arg32(0), name))) return fail(1411); // USER32 class lookup by atom
    auto count = std::min<size_t>(name.size(), us.MaximumLength / 2 - 1);
    if (!vm.writable(us.Buffer, (count + 1) * 2)) return fail(998);
    std::memcpy(gp<char16_t>(us.Buffer), name.data(), count * 2);
    gp<char16_t>(us.Buffer)[count] = 0;
    gp<UnicodeString>(ptr)->Length = count * 2;
    return count;
}

}  // namespace
}  // namespace nt
