#include <algorithm>
#include <unordered_map>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "window_call.hpp"
#include "window.hpp"

namespace nt {
namespace {
struct ScrollInfo {
    u32 size, mask;
    i32 min, max;
    u32 page;
    i32 pos, track;
};
// SB_HORZ/SB_VERT are window state. SB_CTL instead goes through the
// built-in USER32 ScrollBar procedure (SBM_SETSCROLLINFO / GETSCROLLINFO).
thread_local std::unordered_map<u64, ScrollInfo> bars;

u64 scroll_info(Call& c, bool set) {
    auto& vm = AddressSpace::get();
    u64 ptr = c.arg(2);
    if (c.arg32(1) > 1 || !vm.readable(ptr, 24)) return 0;
    auto& si = *gp<ScrollInfo>(ptr);
    if ((si.size != 24 && si.size != 28) || (!set && !vm.writable(ptr, si.size))) return 0;
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = c.arg(0);
    auto reply = client().window(req);
    if (reply.error || reply.window.tid != t_self->tid) return 0;
    auto& bar = bars[reply.window.hwnd * 2 + c.arg32(1)];
    if (!set) {
        if (si.mask & 1) si.min = bar.min, si.max = bar.max;
        if (si.mask & 2) si.page = bar.page;
        if (si.mask & 4) si.pos = bar.pos;
        if ((si.mask & 16) && si.size == 28) si.track = bar.pos;
        return 1;
    }
    if (si.mask & 1) bar.min = si.min, bar.max = std::max(si.min, si.max);
    if (si.mask & 2) bar.page = si.page;
    if (si.mask & 4) bar.pos = si.pos;
    bar.page = std::min<i64>(bar.page, i64(bar.max) - bar.min + 1);
    bar.pos = std::clamp<i64>(bar.pos, bar.min, i64(bar.max) - std::max(1u, bar.page) + 1);
    return bar.pos;
}
NTSYS(NtUserSetScrollInfo) { return scroll_info(c, true); }
NTSYS(NtUserGetScrollInfo) { return scroll_info(c, false); }
} // namespace
} // namespace nt

void nt::attach_control_state() {
    // Win11 USER32 dereferences this pointer even when painting an idle
    // ScrollBar. Its modal loop publishes a tracking context in the slot
    // for nested SIF_TRACKPOS queries; don't reset it on callback reentry.
    static thread_local u64 tracking;
    *gp<u64>(t_self->teb + 0x918) = reinterpret_cast<u64>(&tracking);
}

void nt::release_control_state(u64 hwnd) {
    bars.erase(hwnd * 2);
    bars.erase(hwnd * 2 + 1);
}
