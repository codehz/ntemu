#include "abi/environment.hpp"
#include "kernel_client.hpp"
#include "window_call.hpp"

namespace nt {
namespace {
constexpr u32 disabled = 0x08000000;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

// USER32 drives the modal loop and restores the owner only if it was
// enabled on entry. EnableWindow returns the *previous* disabled bit.
u64 change_enabled(Call& c, u64 hwnd, bool enable) {
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = hwnd;
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    bool was_disabled = reply.window.style & disabled;
    if (was_disabled != enable) return was_disabled;
    req.op = WindowOp::SetLong;
    req.index = -16;
    req.flags = 4;
    req.value = reply.window.style ^ disabled;
    auto update = client().window(req);
    if (update.error) return fail(update.error);
    refresh_input();
    return call_window_proc(c, reply.window, 0x0a, enable, 0,
                            [was_disabled](Call&, u64) { return was_disabled; });
}

NTSYS(NtUserEnableWindow) {
    auto hwnd = c.arg(0);
    if (c.arg32(1)) return change_enabled(c, hwnd, true);
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = hwnd;
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    if (reply.window.style & disabled) return 1;
    // WM_CANCELMODE can destroy the owner or mutate its style. Re-query
    // after the callback instead of restoring a stale style snapshot.
    return call_window_proc(c, reply.window, 0x1f, 0, 0,
                            [hwnd](Call& next, u64) { return change_enabled(next, hwnd, false); });
}
}  // namespace
}  // namespace nt
