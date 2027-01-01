#include "abi/callbacks.hpp"
#include <algorithm>
#include "callback.hpp"
#include "user/user_view.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "abi/user_shared.hpp"

namespace nt {
namespace {
constexpr char16_t module[] = u"C:\\Windows\\System32\\uxtheme.dll";
constexpr char16_t entry[] = u"ThemeInitApiHook";

bool matches(u64 ptr, std::u16string_view expected, bool path = false) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(ptr, sizeof(UnicodeString))) return false;
    auto name = *gp<UnicodeString>(ptr);
    if (name.Length != expected.size()*2 || name.Length > name.MaximumLength ||
        !vm.readable(name.Buffer, name.Length)) return false;
    auto actual = std::u16string_view(gp<char16_t>(name.Buffer), expected.size());
    if (!path) return actual == expected;
    // GetSystemDirectoryW may return a different spelling of System32.
    auto fold = [](char16_t ch) { return ch >= u'A' && ch <= u'Z' ? ch + 32 : int(ch); };
    return std::equal(actual.begin(), actual.end(), expected.begin(),
                      [&](char16_t a, char16_t b) { return fold(a) == fold(b); });
}

// Only the system visual style provider is supported. No client-provided
// library name or function pointer crosses a process boundary.
NTSYS(NtUserRegisterUserApiHook) {
    if (!matches(c.arg(0), module, true) || !matches(c.arg(1), entry) ||
        !matches(c.arg(2), module, true) || !matches(c.arg(3), entry)) return 0;
    return ok(client().set_theme_hook(true));
}

NTSYS(NtUserUnregisterUserApiHook) {
    return ok(client().set_theme_hook(false));
}

NTSYS(NtUserBroadcastThemeChangeEvent) {
    // UxTheme has already published the new sections before this call.
    return ok(client().set_theme_hook(8, c.arg32(1)));
}

NTSYS(NtUserLoadUserApiHook) {
    auto view = user_view();
    if (!view || !(view->flags & 0x10)) return 0;
    // USER32!__ClientLoadLibrary rebases the two offsets in the capture
    // buffer before loading the module and installing its own API table.
    struct Packet {
        u32 size, reserved, count, pad[3];
        u64 relocations, buffer;
        UnicodeString library, function;
        u32 offsets[2];
        char16_t path[std::size(module)], proc[std::size(entry)];
    } packet{};
    static_assert(offsetof(Packet, library) == 0x28 && offsetof(Packet, function) == 0x38);
    packet.size = sizeof(packet);
    packet.count = 2;
    packet.relocations = offsetof(Packet, offsets);
    packet.offsets[0] = 0x30;
    packet.offsets[1] = 0x40;
    packet.library = {sizeof(module)-2, sizeof(module), 0, offsetof(Packet, path)};
    packet.function = {sizeof(entry)-2, sizeof(entry), 0, offsetof(Packet, proc)};
    std::copy_n(module, std::size(module), packet.path);
    std::copy_n(entry, std::size(entry), packet.proc);
    dispatch_user_callback(c, callback_slot::LoadLibrary, &packet, sizeof(packet), [](Call&, NTSTATUS s, u64 result, u32 size) -> u64 {
        return ok(s) && size >= 8 && AddressSpace::get().readable(result, 8) && *gp<u64>(result);
    });
    return 0;
}
}  // namespace
}  // namespace nt
