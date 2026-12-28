#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "user_table.hpp"
#include "vm.hpp"
#include "window_call.hpp"

namespace nt {
namespace {
using Rect = UserWindow::Rect;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

WindowReply monitor(u32 index) {
    WindowRequest request{WindowOp::Monitor};
    request.flags = index;
    return client().window(request);
}

constexpr u32 first = 0x10000u | UserShared::first_monitor;

NTSYS(NtUserGetDpiForCurrentProcess) {
    auto reply = monitor(0);
    return reply.error ? fail(reply.error) : reply.value;
}

NTSYS(NtUserGetDpiForMonitor) {
    auto index = c.arg(0) - first;
    if (index >= UserShared::monitor_limit) return fail(1461);
    if (c.arg32(1) > 2) return fail(87);
    auto reply = monitor(static_cast<u32>(index));
    if (reply.error) return fail(1461);
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || !vm.writable(c.arg(3), 4)) return fail(998);
    *gp<u32>(c.arg(2)) = *gp<u32>(c.arg(3)) = static_cast<u32>(reply.value);
    return 1;
}

NTSYS(NtUserGetHDevName) {
    auto index = c.arg(0) - first;
    if (index >= UserShared::monitor_limit || monitor(static_cast<u32>(index)).error) return fail(1461);
    char16_t name[32] = u"\\\\.\\DISPLAY";
    auto n = index + 1;
    unsigned pos = 11;
    if (n >= 10) name[pos++] = u'0' + n / 10;
    name[pos] = u'0' + n % 10;
    if (!AddressSpace::get().writable(c.arg(1), sizeof(name))) return fail(998);
    std::memcpy(gp<void>(c.arg(1)), name, sizeof(name));
    return 1;
}

struct Enumeration {
    u64 procedure, data;
    Rect clip;
    u32 index;
};

u64 enumerate(Call& c, Enumeration state) {
    while (state.index < UserShared::monitor_limit) {
        auto reply = monitor(state.index);
        if (reply.error) return state.index ? 1 : fail(reply.error);
        auto& w = reply.window;
        Rect rect{std::max(w.x, state.clip.left), std::max(w.y, state.clip.top),
                  std::min(static_cast<i32>(static_cast<u32>(w.x) + w.width), state.clip.right),
                  std::min(static_cast<i32>(static_cast<u32>(w.y) + w.height), state.clip.bottom)};
        auto handle = first + state.index++;
        if (rect.left >= rect.right || rect.top >= rect.bottom) continue;
        const auto rsp = c.rsp();
        auto ptr = align_down(rsp - sizeof(Rect), 16);
        if (!AddressSpace::get().writable(ptr, sizeof(Rect))) return fail(1001);
        *gp<Rect>(ptr) = rect;
        c.reg(REG_RSP) = ptr;
        // With no HDC, MONITORENUMPROC has the same four scalar arguments
        // as __fnDWORD: monitor, zero, guest RECT pointer, caller data.
        WindowInfo callback{};
        callback.proc = state.procedure;
        callback.pid = process().pid;
        callback.tid = t_self->tid;
        callback.hwnd = handle;
        return call_window_proc(c, callback, 0, ptr, state.data, [state, rsp](Call& c, u64 result) -> u64 {
            c.reg(REG_RSP) = rsp;
            return static_cast<u32>(result) ? enumerate(c, state) : 0;
        });
    }
    return 1;
}

NTSYS(NtUserEnumDisplayMonitors) {
    if (c.arg(0)) return fail(6);
    if (!c.arg(2)) return fail(87);
    Enumeration state{c.arg(2), c.arg(3), {INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX}, 0};
    if (c.arg(1)) {
        if (!AddressSpace::get().readable(c.arg(1), sizeof(Rect))) return fail(998);
        state.clip = *gp<Rect>(c.arg(1));
    }
    return enumerate(c, state);
}
}  // namespace
}  // namespace nt
