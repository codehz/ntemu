#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include "abi/user_shared.hpp"
#include "boot.hpp"
#include "callback.hpp"
#include "vm.hpp"
#include "kernel_client.hpp"
#include "window_call.hpp"
#include "user_view.hpp"
#include "image.hpp"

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

// RtlActivateActivationContextUnsafeFast links a caller-owned frame only
// when the handle changes. A null handle masks a non-default caller.
struct ActivationFrame {
    u64 previous, handle;
    u32 flags, padding;
};

struct SavedActivation {
    u64 stack, previous, rsp;

    void restore(Call& c) const {
        if (!stack) return;
        c.reg(REG_RSP) = rsp;
        if (AddressSpace::get().writable(stack, sizeof(u64))) *gp<u64>(stack) = previous;
    }
};

NTSTATUS enter_activation(Call& c, u64 handle, SavedActivation& saved) {
    auto& vm = AddressSpace::get();
    auto stack = *gp<u64>(t_self->teb + teb::ActivationContextStackPointer);
    if (!stack) return st::SUCCESS;
    if (!vm.writable(stack, sizeof(u64))) return st::ACCESS_VIOLATION;
    auto previous = *gp<u64>(stack);
    if (previous && !vm.readable(previous, sizeof(ActivationFrame))) return st::ACCESS_VIOLATION;
    if ((previous ? gp<ActivationFrame>(previous)->handle : 0) == handle) return st::SUCCESS;

    // Reserve space above KiUserCallbackDispatcher's frame. The continuation
    // runs after NtCallbackReturn restores this adjusted stack pointer.
    auto rsp = c.rsp();
    if (rsp < sizeof(ActivationFrame)) return st::STACK_OVERFLOW;
    auto frame = align_down(rsp - sizeof(ActivationFrame), 16);
    if (!vm.writable(frame, sizeof(ActivationFrame))) return st::STACK_OVERFLOW;
    saved = {stack, previous, rsp};
    *gp<ActivationFrame>(frame) = {previous, handle, 0x20, 0};
    *gp<u64>(stack) = frame;
    c.reg(REG_RSP) = frame;
    return st::SUCCESS;
}

// NtUserInitializeClientPfnArrays isn't called in every GUI process. Fetch
// this process's registered USER32 thunks from NTDLL while in guest mode.
using RetrievePfn = NTSTATUS (__attribute__((ms_abi)) *)(u64**, u64**, u64**);
using ClientProc = u64 (__attribute__((ms_abi)) *)(u64, u32, u64, u64, u64);

__attribute__((ms_abi, no_stack_protector))
u64 dispatch_position(u64 hwnd, u32 message, RetrievePfn retrieve, u64 lp, u64 proc) {
    u64 *ansi, *wide, *worker;
    if (retrieve(&ansi, &wide, &worker) == 0)
        return reinterpret_cast<ClientProc>(wide[21])(hwnd, message, 0, lp, proc);
    return reinterpret_cast<ClientProc>(proc)(hwnd, message, 0, lp, 0);
}

}  // namespace

u64 call_window_proc(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp, WindowCompletion done) {
    if (!w.proc || w.tid != t_self->tid || w.pid != process().pid) return done(c, 0);
    DwordMessage packet{w.hwnd, message, 0, wp, lp, 0, w.proc};
    SavedActivation activation{};
    if (!ok(enter_activation(c, w.activation_context, activation))) return done(c, 0);
    auto dpi = enter_window_dpi(w);
    // UxTheme updates its cached screen rectangles in USER32's pre/post
    // WndProc hooks for WM_WINDOWPOSCHANGED, not in DefWindowProc. Calling
    // the application directly leaves the old client area hit-testable.
    if (message == 0x47 && !wp && !w.parent) {
        static const auto retrieve = pe_export(g_ntdll.base, "RtlRetrieveNtUserPfn");
        auto view = user_view();
        if (retrieve && view && view->windows[u16(w.hwnd)].theme_data) {
            struct CallbackWindow { u64 hwnd, wnd, activation; };
            auto slot = gp<CallbackWindow>(t_self->teb + teb::CallbackWindow);
            auto saved = *slot;
            *slot = {w.hwnd, reinterpret_cast<u64>(&view->windows[u16(w.hwnd)]), w.activation_context};
            packet.wparam = retrieve; // WM_WINDOWPOSCHANGED has no wParam.
            packet.extra = w.proc;
            packet.procedure = reinterpret_cast<u64>(dispatch_position);
            done = [slot, saved, resume = std::move(done)](Call& next, u64 result) {
                *slot = saved;
                return resume(next, result);
            };
        }
    }
    auto finish = [dpi, activation, done = std::move(done)](Call& next, NTSTATUS status, u64 buffer, u32 size) {
        activation.restore(next);
        dpi.restore();
        return done(next, message_result(next, status, buffer, size));
    };
    auto status = dispatch_user_callback(c, callback_slot::FnDword, &packet, sizeof(packet), finish);
    return ok(status) ? 0 : finish(c, status, 0, 0);
}

}  // namespace nt
