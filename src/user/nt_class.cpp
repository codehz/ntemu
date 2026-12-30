#include "abi/environment.hpp"
#include <array>
#include <cstring>
#include <map>
#include <mutex>
#include "kernel_client.hpp"
#include "image.hpp"
#include "log.hpp"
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

// ClientThreadSetup passes the three RtlRetrieveNtUserPfn arrays. Their
// byte counts come from USER32's RtlInitializeNtUserPfn call (RVA 6b924).
struct ClientProcs {
    std::array<u64, 24> ansi, wide;
    std::array<u64, 18> worker;
    u64 module;
};
ClientProcs procs{};
std::mutex class_mutex;

NTSYS(NtUserInitializeClientPfnArrays) {
    ClientProcs p;
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(p.ansi)) || !vm.readable(c.arg(1), sizeof(p.wide)) ||
        !vm.readable(c.arg(2), sizeof(p.worker))) return st::ACCESS_VIOLATION;
    std::memcpy(p.ansi.data(), gp<void>(c.arg(0)), sizeof(p.ansi));
    std::memcpy(p.wide.data(), gp<void>(c.arg(1)), sizeof(p.wide));
    std::memcpy(p.worker.data(), gp<void>(c.arg(2)), sizeof(p.worker));
    p.module = c.arg(3);
    std::lock_guard lock(class_mutex);
    procs = p;
    return st::SUCCESS;
}

// Local classes shadow application globals, then USER32's lazy classes.
enum class Scope { Local, Global, System };
struct Key {
    u32 atom;
    Scope scope;
    u64 instance;
    auto operator<=>(const Key&) const = default;
};
std::map<Key, std::shared_ptr<WindowClass>> classes;

auto lookup(ClassId id, u64 instance, bool remove = false) {
    if (!id.atom) {
        u16 atom;
        if (!ok(client().find_atom(id.name, atom))) return classes.end();
        id.atom = atom;
    }
    if (!instance && remove) instance = process().image_base;
    auto it = classes.find({id.atom, Scope::Local, instance});
    if (it != classes.end()) return it;
    it = classes.find({id.atom, Scope::Global, 0});
    if (remove) return it != classes.end() && it->second->instance == instance ? it : classes.end();
    if (it != classes.end()) return it;
    return classes.find({id.atom, Scope::System, 0});
}

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

// Apply COMCTL32 conventions only when that module owns the procedure,
// not to application classes sharing its public atom or HINSTANCE.
bool common_control(u64 instance, u64 proc) {
    auto image = AddressSpace::get().section_at(proc);
    return image && image->image && image->mapped_base == instance &&
           upcase(image->nt_path).ends_with(u"\\COMCTL32.DLL");
}

NTSYS(NtUserRegisterClassExWOW) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(GuestClass)) || !vm.readable(c.arg(3), sizeof(MenuNames)))
        return fail(998);
    auto wc = *gp<GuestClass>(c.arg(0));
    auto menu = *gp<MenuNames>(c.arg(3));
    ClassId id, resolved;
    // The fifth argument is a WORD. USER32 registers #32770 by integer ID,
    // not a string, and supplies a relocated WNDPROC even without client setup.
    u16 fnid = static_cast<u16>(c.arg32(4));
    if (wc.size != sizeof(wc) || wc.class_extra > INT32_MAX || wc.window_extra > INT32_MAX ||
        !read_id(c.arg(1), id) || (c.arg(2) && !read_id(c.arg(2), resolved))) return fail(87);
    if (!wc.instance) wc.instance = process().image_base;
    std::lock_guard lock(class_mutex);
    bool system = fnid >= 0x29a && fnid <= 0x2aa;
    if (system && procs.module && procs.module != wc.instance) return fail(87);
    if (system && !wc.proc) wc.proc = procs.wide[fnid - 0x29a];
    if (!wc.proc) return fail(87);
    constexpr u32 cs_globalclass = 0x4000;
    Scope scope = system ? Scope::System : (wc.style & cs_globalclass) ? Scope::Global : Scope::Local;
    std::u16string name(id.name);
    u16 atom = static_cast<u16>(id.atom);
    if (atom) {
        if (atom >= 0xc000 || !ok(client().query_atom(atom, name))) return fail(87);
    } else if (!ok(client().add_class_atom(name, atom))) return fail(8);
    // Public names and atoms survive version changes. USER32 passes a
    // separate, assembly-qualified name for lookup and unregistration.
    u16 key_atom = atom;
    if (!resolved.name.empty() && resolved.name != id.name) {
        if (!ok(client().add_class_atom(std::u16string(resolved.name), key_atom))) {
            if (atom >= 0xc000) client().delete_class_atom(atom);
            return fail(8);
        }
        if (key_atom == atom) client().delete_class_atom(key_atom);
    }
    Key key{key_atom, scope, scope == Scope::Local ? wc.instance : 0};
    if (classes.contains(key)) {
        if (atom >= 0xc000) client().delete_class_atom(atom);
        if (key_atom != atom) client().delete_class_atom(key_atom);
        return fail(1410); // ERROR_CLASS_ALREADY_EXISTS
    }
    LOG_TRACE("[class] register %s atom=%x key=%x fnid=%x proc=%llx extra=%u", narrow(name).c_str(),
              atom, key_atom, fnid, (unsigned long long)wc.proc, wc.window_extra);
    classes.emplace(key, std::make_shared<WindowClass>(WindowClass{
        wc.proc, wc.instance, atom, wc.style, std::move(name), wc.class_extra, wc.window_extra,
        wc.icon, wc.cursor, wc.background, wc.small_icon, menu.ansi, menu.wide, fnid,
        !system && key_atom != atom && common_control(wc.instance, wc.proc)}));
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
    u64 proc = wc.proc;
    if (c.flag(4) && it->first.scope == Scope::System) {
        auto ansi = procs.ansi[wc.fnid - 0x29a];
        if (ansi) proc = ansi;
    }
    *gp<GuestClass>(c.arg(2)) = {sizeof(GuestClass), wc.style, proc, wc.class_extra, wc.extra_bytes,
                                wc.instance, wc.icon, wc.cursor, wc.background, 0, 0, wc.small_icon};
    *gp<u64>(c.arg(3)) = c.flag(4) ? wc.menu_ansi : wc.menu_wide;
    return wc.atom;
}

NTSYS(NtUserUnregisterClass) {
    ClassId id;
    if (!read_id(c.arg(0), id)) return fail(1411);
    if (!AddressSpace::get().writable(c.arg(2), sizeof(MenuNames))) return fail(998);
    std::lock_guard lock(class_mutex);
    auto it = lookup(id, c.arg(1), true);
    if (it == classes.end()) return fail(1411);
    if (it->second.use_count() != 1) return fail(1412); // ERROR_CLASS_HAS_WINDOWS
    const auto& wc = *it->second;
    *gp<MenuNames>(c.arg(2)) = {wc.menu_ansi, wc.menu_wide};
    if (wc.atom >= 0xc000) client().delete_class_atom(static_cast<u16>(wc.atom));
    if (it->first.atom != wc.atom) client().delete_class_atom(it->first.atom);
    classes.erase(it);
    return 1;
}

} // namespace

std::shared_ptr<WindowClass> find_window_class(std::u16string_view name, u32 atom, u64 instance) {
    std::lock_guard lock(class_mutex);
    ClassId id{name, atom};
    auto it = lookup(id, instance ? instance : process().image_base);
    // CreateWindowEx with NULL hInstance can also name a private class
    // registered by a DLL. Explicit module queries remain strictly scoped.
    if (!instance && it == classes.end()) {
        u16 resolved = static_cast<u16>(atom);
        if (!resolved && !ok(client().find_atom(name, resolved))) return nullptr;
        it = classes.lower_bound({resolved, Scope::Local, 0});
        if (it == classes.end() || it->first.atom != resolved || it->first.scope != Scope::Local) return nullptr;
    }
    return it == classes.end() ? nullptr : it->second;
}

} // namespace nt
