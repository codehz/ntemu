#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include "boot.hpp"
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
    *gp<u32>(t_self->teb + 0x68) = error;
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
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = c.arg(0);
    auto target = client().window(req);
    if (target.error) return fail(target.error);
    if (target.window.tid != t_self->tid) return fail(5);
    if (target.window.style & 0x08000000) return 1;
    return call_window_proc(c, target.window, 0x111, 0x10000 | command, 0, [](Call&, u64) { return 1; });
}
}  // namespace
}  // namespace nt
