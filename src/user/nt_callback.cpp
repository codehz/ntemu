#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include "boot.hpp"
#include "callback.hpp"
#include "vm.hpp"
#include "kernel_client.hpp"
#include "window_call.hpp"

namespace nt {
namespace {

// x64 USER32!__fnDWORD (KernelCallbackTable[2]) invokes the supplied
// procedure and returns a 24-byte reply starting with its LRESULT.
struct DwordMessage {
    u64 hwnd;
    u32 message, padding;
    u64 wparam, lparam, extra, procedure;
};
static_assert(sizeof(DwordMessage) == 0x30);

u64 message_result(Call&, NTSTATUS status, u64 buffer, u32 size) {
    if (!ok(status) || size != 0x18 || !AddressSpace::get().readable(buffer, size)) return 0;
    u64 result;
    std::memcpy(&result, gp<void>(buffer), sizeof(result));
    return result;
}

NTSYS(NtUserDispatchMessage) {
    // Thread WM_TIMER needs no HWND lookup. Its fourth argument is the
    // dispatch tick, not MSG.time or the TIMERPROC stored in MSG.lParam.
    constexpr u32 wm_timer = 0x113;
    if (!AddressSpace::get().readable(c.arg(0), 0x30)) return 0;
    DwordMessage packet{};
    std::memcpy(&packet, gp<void>(c.arg(0)), 0x20);
    if (packet.hwnd) {
        WindowRequest req{};
        req.op = WindowOp::Lookup;
        req.window.hwnd = packet.hwnd;
        auto target = client().window(req);
        if (target.error || target.window.tid != t_self->tid) {
            *gp<u32>(t_self->teb + teb::LastErrorValue) = target.error ? target.error : 1400;
            return 0;
        }
        if (packet.message == 0x0f && target.window.atom == 0x8002) {
            // A dialog procedure may return without calling BeginPaint.
            // Let DefWindowProc erase the original damage in that case,
            // but leave invalidations made during painting for the next frame.
            auto hwnd = packet.hwnd;
            auto serial = paint_serial();
            return call_window_proc(c, target.window, packet.message, packet.wparam, packet.lparam,
                [hwnd, serial](Call& next, u64 result) {
                    if (serial != paint_serial()) return result;
                    QueueRequest region{QueueOp::UpdateRegion};
                    region.msg.hwnd = hwnd;
                    if (!client().user_queue(region).result) return result;
                    return default_paint(next, hwnd);
                });
        }
        if (packet.message != wm_timer || !packet.lparam)
            return call_window_proc(c, target.window, packet.message, packet.wparam, packet.lparam,
                                    [](Call&, u64 result) { return result; });
    } else if (packet.message != wm_timer || !packet.lparam) return 0;
    packet.procedure = packet.lparam;
    packet.lparam = static_cast<u32>(perf_counter_100ns() / 10000);
    dispatch_user_callback(c, callback_slot::FnDword, &packet, sizeof(packet), message_result);
    return 0;
}

}  // namespace
}  // namespace nt
