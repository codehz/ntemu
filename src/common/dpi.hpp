#pragma once
#include "nt.hpp"

namespace nt {
struct Call;

// Native USER32 contexts, not the negative public pseudo-handles.
constexpr u32 dpi_unaware = 0x6010, dpi_system = 0x11, dpi_monitor = 0x12, dpi_monitor_v2 = 0x22;
void set_manifest_dpi(u32 context);
void lock_process_dpi();
u64 initialize_dpi_context(Call& c, u64 thread_info);
u32 system_dpi();
u32 current_dpi_context();
u32 current_dpi();
// Only the calling theme loader enumerates the additional resource plateau.
extern thread_local bool preload_theme_dpi;
// Convert physical monitor edges, not widths, to keep adjacent edges equal.
constexpr i32 monitor_edge(i64 x, u32 physical, u32 effective) {
    if (!physical || physical == effective) return i32(x);
    i64 half = physical / 2;
    return i32((x * effective + (x < 0 ? -half : half)) / physical);
}

template<class Rect>
constexpr Rect monitor_bounds(Rect r, u32 physical, u32 effective) {
    return {monitor_edge(r.left, physical, effective), monitor_edge(r.top, physical, effective),
            monitor_edge(r.right, physical, effective), monitor_edge(r.bottom, physical, effective)};
}
}  // namespace nt
