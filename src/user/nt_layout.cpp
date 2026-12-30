#include "abi/environment.hpp"
#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "keyboard.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
constexpr u64 us = 0x04090409;
constexpr char16_t klid[] = u"00000409";
constexpr u16 name_bytes = sizeof(klid) - sizeof(char16_t);

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

// Guest layout APIs operate on the installed HKL, not the host seat's
// active XKB group. Character zero is represented separately from no key.
constexpr int character(u32 vk, bool shift, bool caps, bool ctrl) {
    if (vk >= 'A' && vk <= 'Z') {
        if (ctrl) return vk - 'A' + 1;
        return vk + (shift != caps ? 0 : 32);
    }
    if (ctrl) {
        switch (vk) {
            case 8: return 127;
            case 13: return 10;
            case 32: return 32;
            case '2': return shift ? 0 : -1;
            case '6': return shift ? 30 : -1;
            case 0xbd: return shift ? 31 : -1;
            case 0xdb: return 27;
            case 0xdc: return 28;
            case 0xdd: return 29;
            default: return -1;
        }
    }
    if (vk >= '0' && vk <= '9') return shift ? ")!@#$%^&*("[vk - '0'] : int(vk);
    if (vk >= 0x60 && vk <= 0x6f) return "0123456789*+,-./"[vk - 0x60];
    if (vk >= 0xba && vk <= 0xc0) return (shift ? ":+<_>?~" : ";=,-./`")[vk - 0xba];
    if (vk >= 0xdb && vk <= 0xde) return (shift ? "{|}\"" : "[\\]'")[vk - 0xdb];
    if (vk == 0xe2) return shift ? '|' : '\\';
    if (vk == 8 || vk == 9 || vk == 13 || vk == 27 || vk == 32) return vk;
    return -1;
}

NTSYS(NtUserMapVirtualKeyEx) {
    u32 code = c.arg32(0), mode = c.arg32(1);
    if (mode == 2) {
        int ch = character(code, false, true, false);
        return ch < 0 ? 0 : ch;
    }
    if (mode > 4) return 0;
    bool from_vk = mode == 0 || mode == 4;
    if (from_vk && code >= 16 && code <= 18) code = 0xa0 + (code - 16) * 2;
    // Non-extended keypad scans map to navigation VKs. In the reverse
    // direction use the dedicated E0 keys for navigation and allow VK_NUMPADn.
    for (u32 key = 1; key < 128; ++key) {
        auto packed = keyboard::physical(key, from_vk && code != 12);
        if (!packed) continue;
        u32 vk = packed & 255, scan = packed >> 8;
        u32 extended = scan > 255 ? 0xe000 | (scan & 255) : scan;
        if (vk == 0x13) extended = 0xe11d;
        if (from_vk) {
            if (keyboard::sided(vk, scan) == code) return mode == 4 ? extended : scan & 255;
        } else if (extended == code || (code == 0x45 && vk == 0x90)) {
            return mode == 3 ? keyboard::sided(vk, scan) : vk;
        }
    }
    return 0;
}

NTSYS(NtUserToUnicodeEx) {
    if (static_cast<i32>(c.arg32(4)) <= 0 || (c.arg32(1) & 0x8000)) return 0;
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(2), 256) || !vm.writable(c.arg(3), sizeof(u16))) return fail(998);
    auto* keys = gp<u8>(c.arg(2));
    auto down = [keys](u32 vk) {
        auto left = 0xa0 + (vk - 16) * 2;
        return (keys[vk] | keys[left] | keys[left + 1]) & 128;
    };
    if (down(17) && down(18)) return 0;
    int ch = character(c.arg32(0), down(16), keys[20] & 1, down(17));
    if (ch < 0) return 0;
    *gp<u16>(c.arg(3)) = ch;
    return 1;
}

NTSYS(NtUserVkKeyScanEx) {
    int ch = c.arg32(0) & 0xffff;
    for (int flags : {0, 1, 2, 3}) {
        for (int vk = 1; vk <= 0xe2; ++vk) {
            if (vk >= 0x60 && vk <= 0x6f) continue;
            if (character(vk, flags & 1, false, flags & 2) == ch) return vk | (flags << 8);
        }
    }
    return 0xffff;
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
