#include "kernel_client.hpp"
#include "key_security.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "wire/driver_io.hpp"

namespace nt {
namespace {
NTSTATUS driver_service(u64 address, bool unload) {
    const auto subject = cm::effective_subject();
    if (!(subject.privileges & driver_io::LoadPrivilege)) return st::PRIVILEGE_NOT_HELD;
    if (subject.restrictions.filtered) return st::ACCESS_DENIED;
    auto& vm = AddressSpace::get();
    if (!vm.readable(address, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
    auto name = *gp<const UnicodeString>(address);
    if (!name.Length || name.Length % 2 || name.Length > name.MaximumLength) return st::INVALID_PARAMETER;
    if (name.Length / 2 > driver_io::Services.size() + 256) return st::NAME_TOO_LONG;
    if (!vm.readable(name.Buffer, name.Length)) return st::ACCESS_VIOLATION;
    return client().driver_service(unload, read_wide(name.Buffer, name.Length / 2));
}
} // namespace

NTSYS(NtLoadDriver) { return driver_service(c.arg(0), false); }
NTSYS(NtUnloadDriver) { return driver_service(c.arg(0), true); }
} // namespace nt
