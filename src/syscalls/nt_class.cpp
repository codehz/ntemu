#include <map>
#include <mutex>
#include "syscall.hpp"
#include "vm.hpp"
#include "window_class.hpp"

namespace nt {
namespace {

struct GuestClass {
    u32 size, style;
    u64 proc;
    u32 class_extra, window_extra;
    u64 instance, icon, cursor, background, menu, name, small_icon;
};
static_assert(sizeof(GuestClass) == 80);

// USER32 owns both heap copies until registration succeeds, then frees them
// using the pair returned by NtUserUnregisterClass. Resource IDs need no copy.
struct MenuNames { u64 ansi, wide; };

struct ClassId {
    std::u16string_view name;
    u32 atom = 0;
};

bool read_id(u64 address, ClassId& id) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(address, sizeof(UnicodeString))) return false;
    auto s = *gp<UnicodeString>(address);
    if (s.Buffer <= 0xffff) {
        id.atom = static_cast<u32>(s.Buffer);
        return id.atom && !s.Length;
    }
    if (!s.Length || s.Length > 510 || s.Length % 2 || s.Length > s.MaximumLength ||
        !vm.readable(s.Buffer, s.Length)) return false;
    id.name = std::u16string_view(gp<char16_t>(s.Buffer), s.Length / 2);
    return true;
}

// Use the same l_intl.nls uppercase deltas as the guest's RtlUpcaseUnicodeChar.
std::u16string fold(std::u16string_view name) {
    const auto* table = gp<u16>(*gp<u64>(process().peb + 0xb0)) + 2;
    std::u16string key(name);
    for (char16_t& ch : key) {
        auto block = table[ch >> 8];
        auto row = table[block + ((ch >> 4) & 15)];
        ch = static_cast<char16_t>(ch + table[row + (ch & 15)]);
    }
    return key;
}

// The atom belongs to the name; different modules can register it separately.
std::mutex class_mutex;
std::map<std::u16string, u32> atoms;
using Key = std::pair<u32, u64>;
std::map<Key, std::shared_ptr<WindowClass>> classes;

u32 allocate_atom() {
    static u32 next = 0xc000;
    if (atoms.size() == 0x4000) return 0;
    for (;;) {
        u32 atom = next++;
        if (next == 0x10000) next = 0xc000;
        auto it = classes.lower_bound({atom, 0});
        if (it == classes.end() || it->first.first != atom) return atom;
    }
}

auto lookup(ClassId id, u64 instance) {
    if (!id.atom) {
        auto it = atoms.find(fold(id.name));
        if (it == atoms.end()) return classes.end();
        id.atom = it->second;
    }
    return classes.find({id.atom, instance ? instance : process().image_base});
}

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

NTSYS(NtUserRegisterClassExWOW) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(GuestClass)) || !vm.readable(c.arg(3), sizeof(MenuNames)))
        return fail(998);
    auto wc = *gp<GuestClass>(c.arg(0));
    auto menu = *gp<MenuNames>(c.arg(3));
    ClassId id;
    if (wc.size != sizeof(wc) || !wc.proc || wc.class_extra > INT32_MAX || wc.window_extra > INT32_MAX ||
        !read_id(c.arg(1), id) || id.atom) return fail(87);
    if (!wc.instance) wc.instance = process().image_base;
    auto name = fold(id.name);
    std::lock_guard lock(class_mutex);
    auto it = atoms.find(name);
    u32 atom = it == atoms.end() ? allocate_atom() : it->second;
    if (!atom) return fail(8);
    Key key{atom, wc.instance};
    if (classes.contains(key)) return fail(1410); // ERROR_CLASS_ALREADY_EXISTS
    if (it == atoms.end()) atoms.emplace(std::move(name), atom);
    classes.emplace(key, std::make_shared<WindowClass>(WindowClass{
        wc.proc, wc.instance, atom, wc.style, std::u16string(id.name), wc.class_extra, wc.window_extra,
        wc.icon, wc.cursor, wc.background, wc.small_icon, menu.ansi, menu.wide}));
    return atom;
}

NTSYS(NtUserGetClassInfoEx) {
    ClassId id;
    if (!read_id(c.arg(1), id)) return fail(1411);
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), sizeof(GuestClass)) || !vm.writable(c.arg(3), sizeof(u64))) return fail(998);
    std::lock_guard lock(class_mutex);
    auto it = lookup(id, c.arg(0));
    if (it == classes.end()) return fail(1411); // ERROR_CLASS_DOES_NOT_EXIST
    const auto& wc = *it->second;
    // USER32 fills lpszClassName from the original API argument and lpszMenuName from R9.
    *gp<GuestClass>(c.arg(2)) = {sizeof(GuestClass), wc.style, wc.proc, wc.class_extra, wc.extra_bytes,
                                wc.instance, wc.icon, wc.cursor, wc.background, 0, 0, wc.small_icon};
    *gp<u64>(c.arg(3)) = c.flag(4) ? wc.menu_ansi : wc.menu_wide;
    return wc.atom;
}

NTSYS(NtUserUnregisterClass) {
    ClassId id;
    if (!read_id(c.arg(0), id)) return fail(1411);
    if (!AddressSpace::get().writable(c.arg(2), sizeof(MenuNames))) return fail(998);
    std::lock_guard lock(class_mutex);
    auto it = lookup(id, c.arg(1));
    if (it == classes.end()) return fail(1411);
    if (it->second.use_count() != 1) return fail(1412); // ERROR_CLASS_HAS_WINDOWS
    const auto& wc = *it->second;
    *gp<MenuNames>(c.arg(2)) = {wc.menu_ansi, wc.menu_wide};
    auto first = classes.lower_bound({wc.atom, 0});
    if (first == it && (std::next(it) == classes.end() || std::next(it)->first.first != wc.atom))
        atoms.erase(fold(wc.name));
    classes.erase(it);
    return 1;
}

} // namespace

std::shared_ptr<WindowClass> find_window_class(std::u16string_view name, u32 atom, u64 instance) {
    std::lock_guard lock(class_mutex);
    auto it = lookup({name, atom}, instance);
    return it == classes.end() ? nullptr : it->second;
}

} // namespace nt
