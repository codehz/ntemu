#include "abi/environment.hpp"
#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include "boot.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "kernel_client.hpp"
#include "window_call.hpp"
#include "vm.hpp"

namespace nt { u32 accelerator_modifiers(); }
namespace nt {
namespace {
struct Accel { u8 flags, padding; u16 key, command; };
std::mutex table_mutex;
std::map<u32, std::vector<Accel>> tables;
u32 serial = 0x40000000;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

NTSYS(NtUserCreateAcceleratorTable) {
    u32 count = c.arg32(1);
    if (!count || count > 65535) return fail(87);
    if (!AddressSpace::get().readable(c.arg(0), count * sizeof(Accel))) return fail(998);
    auto* first = gp<Accel>(c.arg(0));
    std::lock_guard lock(table_mutex);
    auto& table = tables[++serial];
    table.assign(first, first + count);
    for (auto& a : table) a.flags &= 0x7f;
    return serial;
}

NTSYS(NtUserCopyAcceleratorTable) {
    std::lock_guard lock(table_mutex);
    auto it = tables.find(c.arg32(0));
    if (it == tables.end()) return fail(6);
    u32 count = it->second.size();
    if (!c.arg(1)) return count;
    count = std::min(count, c.arg32(2));
    if (!AddressSpace::get().writable(c.arg(1), count * sizeof(Accel))) return fail(998);
    std::memcpy(gp<void>(c.arg(1)), it->second.data(), count * sizeof(Accel));
    return count;
}

NTSYS(NtUserDestroyAcceleratorTable) {
    std::lock_guard lock(table_mutex);
    return tables.erase(c.arg32(0)) ? 1 : fail(6);
}

struct CommandPath {
    bool found = false, disabled = false;
    u64 popup = 0;
    u32 index = 0;
};

// Retain handles, not shared item pointers, across guest callbacks.
CommandPath find_command(u64 bar, u16 command, u32 level) {
    auto shared = user_view();
    if (!bar || !shared || shared->menus[u16(bar)].handle != bar) return {};
    auto base = reinterpret_cast<const u8*>(shared);
    auto search = [&](auto&& self, const UserMenu& menu, u32 depth) -> CommandPath {
        auto items = reinterpret_cast<const UserMenuItem*>(base + menu.items);
        for (u32 i = 0; i < menu.count; ++i) {
            auto& item = items[i];
            bool disabled = (item.state & 3) || (item.type & 0x800);
            if (!item.submenu) {
                if (item.id == command) return {true, disabled};
                continue;
            }
            auto child = reinterpret_cast<const UserMenu*>(base + item.submenu);
            auto path = self(self, *child, depth + 1);
            if (!path.found) continue;
            path.disabled |= disabled;
            if (depth == level) {
                path.popup = child->handle;
                path.index = i;
            }
            return path;
        }
        return {};
    };
    return search(search, shared->menus[u16(bar)], 0);
}

u64 translate_command(Call& c, u64 hwnd, u16 command, int level = -1) {
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = hwnd;
    auto target = client().window(req);
    if (target.error) return level < 0 ? fail(target.error) : 1;
    auto& w = target.window;
    if (w.tid != t_self->tid) return fail(5);
    if (w.style & 0x08000000) return 1;
    auto bar = (w.style & 0xc0000000) == 0x40000000 ? 0 : w.menu;
    auto path = bar ? find_command(bar, command, level) : CommandPath{};
    if (path.found) {
        if (level < 0 || path.popup) {
            return call_window_proc(c, w, level < 0 ? 0x116 : 0x117, level < 0 ? bar : path.popup,
                                    path.index, [hwnd, command, level](Call& next, u64) {
                return translate_command(next, hwnd, command, level + 1);
            });
        }
        if (path.disabled || (w.style & (1u << 29))) return 1;
    } else if (level >= 0) {
        // The command was removed during WM_INITMENU/WM_INITMENUPOPUP.
        return 1;
    }
    return call_window_proc(c, w, 0x111, 0x10000 | command, 0, [](Call&, u64) { return 1; });
}

NTSYS(NtUserTranslateAccelerator) {
    if (!AddressSpace::get().readable(c.arg(2), 48)) return fail(998);
    u32 msg = *gp<u32>(c.arg(2) + 8);
    u64 key = *gp<u64>(c.arg(2) + 16);
    bool virt = msg == 0x100 || msg == 0x104;
    if (!virt && msg != 0x102 && msg != 0x106) return 0;
    auto mods = accelerator_modifiers();
    if (mods == UINT32_MAX) return 0;
    u16 command;
    {
        std::lock_guard lock(table_mutex);
        auto it = tables.find(c.arg32(1));
        if (it == tables.end()) return fail(6);
        unsigned mask = virt ? 29 : 17;
        auto found = std::find_if(it->second.begin(), it->second.end(), [&](const Accel& a) {
            return a.key == key && (a.flags & mask) == ((mods | unsigned(virt)) & mask);
        });
        if (found == it->second.end()) return 0;
        command = found->command;
    }
    return translate_command(c, c.arg(0), command);
}
}  // namespace
}  // namespace nt
