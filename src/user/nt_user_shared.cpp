#include "user_view.hpp"
#include "image.hpp"
#include "abi/environment.hpp"
#include "abi/csr_layout.hpp"
#include "abi/user_shared.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include <mutex>
#include <cstring>

namespace nt {
using namespace csr_layout;

namespace {
NTSTATUS map_user(u64& base) {
    static std::mutex lock;
    static u64 view = 0;
    static std::weak_ptr<SectionImage> mapped;
    std::lock_guard guard(lock);
    auto& vm = AddressSpace::get();
    auto previous = mapped.lock();
    if (!previous || vm.section_at(view) != previous) {
        auto section = std::make_shared<SectionImage>();
        section->fd = client().user_shared_fd();
        if (section->fd < 0) return st::INSUFFICIENT_RESOURCES;
        section->owns_fd = true;
        section->size = sizeof(UserShared);
        section->attrs = SEC_COMMIT;
        section->prot = PAGE_READONLY;
        view = 0;
        auto s = vm.map_view(view, section->size, MEM_MAPPED, PAGE_READONLY, section->fd, 0, true, section);
        if (!ok(s)) return s;
        mapped = section;
    }
    base = view;
    return st::SUCCESS;
}

// Without a TEB desktop mapping user32 calls here after validating the
// entry. Recheck the generation in case another process recycled the slot.
NTSYS(NtUserMapDesktopObject) {
    u64 base;
    if (!ok(map_user(base))) return 0;
    auto* shared = gp<UserShared>(base);
    u16 index = static_cast<u16>(c.arg32(0));
    auto state = __atomic_load_n(&shared->entries[index].state, __ATOMIC_ACQUIRE);
    u32 generation = (c.arg32(0) >> 16) & 0x7fff;
    if (generation != 0x7fff && generation != (state >> 16)) return 0;
    switch (state & 0xffff) {
        case UserShared::menu_type:
            return reinterpret_cast<u64>(&shared->menus[index]);
        case UserShared::callproc_type:
            if (shared->entries[index].desktop != process().pid) return 0;
            return reinterpret_cast<u64>(&shared->callprocs[index]);
        case UserShared::window_type: {
            auto& window = shared->windows[index];
            bool local = window.pid == *gp<u64>(t_self->teb + teb::ClientId);
            return reinterpret_cast<u64>(local ? &window : &shared->foreign[index]);
        }
        default:
            return 0;
    }
}

u64 create_menu(bool popup) {
    auto handle = client().create_menu(popup);
    if (!handle) *gp<u32>(t_self->teb + teb::LastErrorValue) = 1158; // ERROR_NO_MORE_USER_HANDLES
    return handle;
}

NTSYS(NtUserCreateMenu) { return create_menu(false); }
NTSYS(NtUserCreatePopupMenu) { return create_menu(true); }
NTSYS(NtUserDestroyMenu) {
    if (client().destroy_menu(c.arg(0))) return 1;
    *gp<u32>(t_self->teb + teb::LastErrorValue) = 1401; // ERROR_INVALID_MENU_HANDLE
    return 0;
}

}  // namespace

// Win11 x64 USERCONNECT: version fields followed by SHAREDINFO at +8.
// USER32 reads SERVERINFO even in a console process with no desktop objects.
NTSTATUS connect_user(u64 info, u32 size) {
    if (size != user_connect::Size) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(info, size)) return st::ACCESS_VIOLATION;
    u64 user_view;
    auto s = map_user(user_view);
    if (!ok(s)) return s;
    std::memset(gp<void>(info + user_connect::Server), 0, size - user_connect::Server);
    *gp<u64>(info + user_connect::Server) = user_view;
    *gp<u64>(info + user_connect::Entries) = user_view + offsetof(UserShared, entries);
    *gp<u32>(info + user_connect::EntrySize) = sizeof(UserEntry);
    *gp<u64>(info + user_connect::Display) = user_view + offsetof(UserShared, display);
    *gp<u64>(info + user_connect::Delta) = user_view; // monitor links are section offsets
    // SHAREDINFO.awmControl[fnid - FNID_FIRST], starting at +0x28.
    // ScrollBar, Button, ComboBox, Edit, ListBox (also ComboLBox), Static.
    for (u32 fnid : {0x29a, 0x2a1, 0x2a2, 0x2a5, 0x2a6, 0x2a8}) {
        u64 mask = info + user_connect::Controls + (fnid - user_connect::FirstFn) * user_connect::MaskStride;
        *gp<u32>(mask) = sizeof(UserShared::control_messages) * 8 - 1;
        *gp<u64>(mask + 8) = user_view + offsetof(UserShared, control_messages);
    }
    // SHAREDINFO +0x218/+0x228: inclusive maximum and byte bitmap.
    // Even an empty client mask needs a readable byte for WM_NULL.
    *gp<u32>(info + user_connect::DefMax) = UserShared::def_max;
    *gp<u64>(info + user_connect::DefMessages) = user_view + offsetof(UserShared, def_messages);
    *gp<u64>(info + user_connect::ClientMessages) = user_view + offsetof(UserShared, client_messages);
    return st::SUCCESS;
}

void set_user_desktop(u64 teb, bool input) {
    // USER32 compares DESKTOPINFO's first word with the USER handle's
    // desktop tag, both for GetForegroundWindow and for direct WND access.
    // Scope that mapping to the process: WND.proc and client_extra are local.
    // USER32 also reads desktop flags at +0x40 and hook state beyond it.
    // Reserve separate guest pages for the two mappings, not space in the TEB.
    struct DesktopInfo {
        u64 identity, root;
        u8 reserved[0x40 - 16]{};
        // USER32!IsThreadDesktopComposited gates DPI virtualization even
        // for classic frames. Without this, unaware threads see system DPI.
        u32 flags = 1;
    };
    static_assert(offsetof(DesktopInfo, flags) == 0x40);
    static const u64 descriptors = []() -> u64 {
        auto& vm = AddressSpace::get();
        u64 base = 0, size = 2 * kPage;
        if (!ok(vm.allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        *gp<DesktopInfo>(base) = {process().pid, offsetof(UserShared, windows)};
        *gp<DesktopInfo>(base + kPage) = {UINT64_MAX, offsetof(UserShared, windows)};
        u32 old;
        if (!ok(vm.protect(base, size, PAGE_READONLY, old))) {
            vm.free(base, size, MEM_RELEASE);
            return 0;
        }
        return base;
    }();
    if (descriptors) *gp<u64>(teb + teb::DesktopInfo) = descriptors + (input ? 0 : kPage);
}

bool attach_user_desktop(u64 teb) {
    u64 base;
    if (!ok(map_user(base))) return false;
    *gp<u16>(teb + teb::ExpectedVersion) = 0x0a00; // CLIENTINFO expected Windows version; disables Win3.x metric adjustments
    auto desktop = client().user_object(UserOp::GetDesktop, 0, 0, {}, t_self->tid);
    if (!ok(desktop.status)) return false;
    set_user_desktop(teb, desktop.visible);
    client().release_object(desktop.id);
    if (!*gp<u64>(teb + teb::DesktopInfo)) return false;
    *gp<u64>(teb + teb::DesktopDelta) = base;
    // USER32 checks separate generations for GetKeyState and GetAsyncKeyState
    // below VK 32. Neither TEB bitmap is populated; force both through NT.
    *gp<u32>(teb + teb::KeyStateSerial) = UINT32_MAX;
    *gp<u32>(teb + teb::AsyncKeyStateSerial) = UINT32_MAX;
    return true;
}

const UserShared* user_view() {
    u64 base;
    return ok(map_user(base)) ? gp<UserShared>(base) : nullptr;
}

const SystemColors& session_colors() {
    auto view = user_view();
    return view ? view->colors : default_colors;
}

ColorMode session_color_mode() {
    auto view = user_view();
    return view ? view->color_mode : ColorMode::Default;
}
}  // namespace nt
