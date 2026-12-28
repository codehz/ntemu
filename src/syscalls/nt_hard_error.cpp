#include <sys/uio.h>
#include <unistd.h>

#include "log.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

constexpr NTSTATUS ordinal_not_found = 0xC0000138;

// Snapshot guest data once. A concurrent unmap after the VM check must not
// fault the host while it is reporting a guest failure.
bool capture(u64 address, void* dest, size_t bytes) {
    if (!AddressSpace::get().readable(address, bytes)) return false;
    iovec local{dest, bytes}, remote{reinterpret_cast<void*>(address), bytes};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(bytes);
}

NTSTATUS capture_string(u64 address, std::string& text) {
    UnicodeString name;
    if (!capture(address, &name, sizeof(name))) return st::ACCESS_VIOLATION;
    if ((name.Length & 1) || name.Length > name.MaximumLength) return st::INVALID_PARAMETER;
    if (!name.Length) return st::SUCCESS;

    std::u16string value(name.Length / sizeof(char16_t), 0);
    if (!capture(name.Buffer, value.data(), name.Length)) return st::ACCESS_VIOLATION;
    // Keep counted strings (including embedded NULs) on one diagnostic line.
    for (auto& ch : value) {
        if (ch < 0x20 || ch == 0x7f) ch = u'?';
    }
    text = narrow(value);
    return st::SUCCESS;
}

enum Response : u32 { ReturnToCaller = 0, Abort = 2, Cancel = 3, No = 5, Ok = 6 };

}  // namespace

NTSYS(NtRaiseHardError) {
    const NTSTATUS status = c.arg32(0);
    const u32 count = c.arg32(1), mask = c.arg32(2);
    const u64 parameters = c.arg(3);
    if (count > 4 || (mask >> count) || (!count && parameters)) return st::INVALID_PARAMETER;

    const u32 option = c.arg32(4);
    const u64 output = c.arg(5);
    Response response;
    switch (option) {
        case 0: response = Abort; break;           // AbortRetryIgnore
        case 1: response = Ok; break;              // Ok
        case 2: case 3: case 5: response = Cancel; break;  // OkCancel, RetryCancel, YesNoCancel
        case 4: response = No; break;              // YesNo
        case 6: return st::PRIVILEGE_NOT_HELD;     // ShutdownSystem
        case 7: response = Ok; break;              // OkNoWait
        case 8: response = ReturnToCaller; break;  // CancelTryContinue is not displayed
        default: return st::INVALID_PARAMETER;
    }
    if (!AddressSpace::get().writable(output, sizeof(response))) return st::ACCESS_VIOLATION;

    u64 values[4];
    if (count && !capture(parameters, values, count * sizeof(u64))) return st::ACCESS_VIOLATION;
    std::string strings[4];
    for (u32 i = 0; i < count; ++i) {
        if (!(mask & (1u << i))) continue;
        NTSTATUS s = capture_string(values[i], strings[i]);
        if (!ok(s)) return s;
    }

    // Strip HARDERROR_OVERRIDE_ERRORMODE only for message selection.
    const NTSTATUS code = status & ~0x10000000u;
    const char* label = "";
    if (code == st::DLL_NOT_FOUND) label = " STATUS_DLL_NOT_FOUND";
    else if (code == ordinal_not_found) label = " STATUS_ORDINAL_NOT_FOUND";
    else if (code == st::ENTRYPOINT_NOT_FOUND) label = " STATUS_ENTRYPOINT_NOT_FOUND";
    std::string details;
    for (u32 i = 0; i < count; ++i) {
        if (mask & (1u << i)) {
            if (i == 0 && code == st::ENTRYPOINT_NOT_FOUND) details += " symbol=";
            else if (i == 0 && code == st::DLL_NOT_FOUND) details += " dll=";
            else if (i == 1 && (code == ordinal_not_found || code == st::ENTRYPOINT_NOT_FOUND))
                details += " image=";
            else details += " ";
            details += '"';
            details += strings[i];
            details += '"';
        } else {
            if (!i && code == ordinal_not_found) details += " ordinal=";
            else details += " ";
            details += std::to_string(values[i]);
        }
    }
    LOG_WARN("[hard error] NtRaiseHardError status=0x%08x%s%s", status, label, details.c_str());

    iovec local{&response, sizeof(response)}, remote{reinterpret_cast<void*>(output), sizeof(response)};
    if (process_vm_writev(getpid(), &local, 1, &remote, 1, 0) != sizeof(response))
        return st::ACCESS_VIOLATION;
    return st::SUCCESS;
}

}  // namespace nt
