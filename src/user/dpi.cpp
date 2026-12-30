#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include "dpi.hpp"
#include "boot.hpp"
#include "callback.hpp"
#include "window_call.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>

namespace nt {
namespace {
// Zero means implicit unaware: the first process setter can still opt in.
std::atomic<u32> process_context{};
thread_local u32 callback_monitor_dpi{};

u32* thread_context_field() {
    return t_self && t_self->teb ? gp<u32>(t_self->teb + teb::DpiContext) : nullptr;
}

bool legacy() {
    static const bool enabled = [] {
        auto mode = std::getenv("NTEMU_DPI_MODE");
        return mode && !std::strcmp(mode, "legacy");
    }();
    return enabled;
}

u32 process_default() {
    u32 context = process_context.load();
    if (!context) return dpi_unaware;
    // Resolve the manifest's system DPI only after the USER connection exists.
    if (context == dpi_system) return dpi_system | ((system_dpi() & 0x1ff) << 8);
    return context;
}

NTSYS(NtUserSetProcessDpiAwarenessContext) {
    // USER32 normalizes pseudo-handles and updates its own default on success.
    u32 context = c.arg32(0), expected = 0;
    if (legacy()) return 0;
    if (context != dpi_unaware && context != (dpi_unaware | 0x40000000u) &&
        context != dpi_monitor && context != dpi_monitor_v2 && (context & ~0x1ff00u) != dpi_system) return 0;
    return process_context.compare_exchange_strong(expected, context);
}

NTSYS(NtUserGetProcessDpiAwarenessContext) { return process_default(); }
NTSYS(NtUserGetSystemDpiForProcess) { return legacy() ? 96 : system_dpi(); }
}  // namespace

void set_manifest_dpi(u32 context) {
    if (!legacy()) process_context = context;
}

void lock_process_dpi() {
    u32 expected = 0;
    process_context.compare_exchange_strong(expected, dpi_unaware);
}

u64 initialize_dpi_context(Call& c, u64 thread_info) {
    static std::atomic<bool> published{};
    if (!process_context.load() || published.exchange(true)) return thread_info;
    // Win11 x64 KernelCallbackTable[58] consumes a DWORD and sets both
    // USER32's process context and its process-awareness-already-set flag.
    u32 context = process_default();
    auto status = dispatch_user_callback(c, callback_slot::SetDpiContext, &context, sizeof(context),
        [thread_info](Call&, NTSTATUS, u64, u32) { return thread_info; });
    if (ok(status)) return 0;
    published = false;
    return thread_info;
}

u32 current_dpi_context() {
    if (legacy()) return dpi_unaware;
    // SetThreadDpiAwarenessContext writes Win32ClientInfo directly. Restoring
    // the high-bit process sentinel clears this field, it never stores the bit.
    auto field = thread_context_field();
    u32 context = field ? *field : 0;
    return context ? context : process_default();
}

u32 current_dpi() {
    auto awareness = current_dpi_context() & 0xf;
    if (awareness == (dpi_monitor & 0xf) && callback_monitor_dpi) return callback_monitor_dpi;
    return awareness ? system_dpi() : 96;
}

SavedWindowDpi enter_window_dpi(const WindowInfo& window) {
    // Non-window callbacks also use the scalar packet, with no DPI context.
    if (!window.dpi_context) return {};
    auto field = thread_context_field();
    if (!field) return {};
    SavedWindowDpi saved{field, *field, callback_monitor_dpi};
    *field = legacy() ? dpi_unaware : window.dpi_context;
    callback_monitor_dpi = (*field & 0xf) == (dpi_monitor & 0xf) ? window.dpi : 0;
    return saved;
}

void SavedWindowDpi::restore() const {
    if (!field) return;
    *field = raw_context;
    callback_monitor_dpi = monitor_dpi;
}
}  // namespace nt
