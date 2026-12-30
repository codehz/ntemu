#include "abi/environment.hpp"
#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "csr.hpp"
#include "dpi.hpp"
#include "position.hpp"
#include "kernel_client.hpp"
#include "abi/user_shared.hpp"
#include "vm.hpp"
#include "window_call.hpp"

namespace nt {
thread_local bool preload_theme_dpi;
u32 system_dpi() {
    auto shared = user_view();
    return shared ? shared->primary_dpi : 96;
}

namespace {
using Rect = UserWindow::Rect;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

WindowReply monitor(u32 index) {
    WindowRequest request{WindowOp::Monitor};
    request.flags = index;
    return client().window(request);
}

constexpr u32 first = 0x10000u | UserShared::first_monitor;
constexpr u32 resource_monitor = first + UserShared::monitor_limit;
constexpr u32 resource_dpis[] = {120, 144, 192, 240, 288, 384};

// USER32's GetWindowRect and coordinate fast paths pass target then source
// contexts. Per-monitor contexts have no embedded DPI, unlike system/unaware.
u64 transform(Call& c, unsigned count) {
    if (!AddressSpace::get().writable(c.arg(0), count * sizeof(i32))) return fail(998);
    auto density = [](u32 context) {
        auto encoded = (context >> 8) & 0x1ff;
        return encoded ? encoded : system_dpi();
    };
    auto target = density(c.arg32(1)), source = density(c.arg32(2));
    auto coords = gp<i32>(c.arg(0));
    for (unsigned i = 0; i < count; ++i) coords[i] = monitor_edge(coords[i], source, target);
    return 1;
}

NTSYS(NtUserTransformPoint) { return transform(c, 2); }
NTSYS(NtUserTransformRect) { return transform(c, 4); }

NTSYS(NtUserGetDpiForCurrentProcess) {
    return system_dpi(); // USER32 virtualizes this cached value for unaware callers.
}

NTSYS(NtUserGetDpiForMonitor) {
    auto index = c.arg(0) - first;
    auto plateau = c.arg(0) - resource_monitor;
    bool resource = preload_theme_dpi && plateau < std::size(resource_dpis);
    if (!resource && index >= UserShared::monitor_limit) return fail(1461);
    if (c.arg32(1) > 2) return fail(87);
    auto reply = monitor(resource ? 0 : static_cast<u32>(index));
    if (reply.error) return fail(1461);
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), 4) || !vm.writable(c.arg(3), 4)) return fail(998);
    bool physical = c.arg32(1) || (current_dpi_context() & 15) == 2;
    auto dpi = resource ? resource_dpis[plateau] : physical ? static_cast<u32>(reply.value) : current_dpi();
    *gp<u32>(c.arg(2)) = *gp<u32>(c.arg(3)) = dpi;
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
    size_t plateau = preload_theme_dpi ? 0 : std::size(resource_dpis);
};

u64 enumerate(Call& c, Enumeration state) {
    while (state.index < UserShared::monitor_limit) {
        // The pinned UxTheme loader derives its bitmap set from the system
        // DPI and EnumDisplayMonitors. Request high DPI plateaus without
        // changing the shared display list, system metrics or real handles.
        bool resource = state.plateau < std::size(resource_dpis);
        auto reply = monitor(state.index);
        if (reply.error) return state.index ? 1 : fail(reply.error);
        auto& w = reply.window;
        const auto dpi = current_dpi();
        if ((current_dpi_context() & 15) != 2 && dpi != reply.value) {
            auto logical = [&](i64 x) { return monitor_edge(x, reply.value, dpi); };
            auto right = logical(i64(w.x) + w.width), bottom = logical(i64(w.y) + w.height);
            w.x = logical(w.x);
            w.y = logical(w.y);
            w.width = right - w.x;
            w.height = bottom - w.y;
        }
        Rect rect{std::max(w.x, state.clip.left), std::max(w.y, state.clip.top),
                  std::min(static_cast<i32>(static_cast<u32>(w.x) + w.width), state.clip.right),
                  std::min(static_cast<i32>(static_cast<u32>(w.y) + w.height), state.clip.bottom)};
        auto handle = resource ? resource_monitor + state.plateau++ : first + state.index++;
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
