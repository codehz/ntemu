#pragma once
#include "syscall.hpp"
#include "dpi.hpp"
#include "window.hpp"

namespace nt {
// Placement and accessibility APIs virtualize in the calling thread's coordinates.
// A PM caller addressing a PM window uses that output's pixels even outside its WndProc.
inline u32 placement_dpi(const auto& w) {
    if ((current_dpi_context() & 15) == (dpi_monitor & 15) &&
        (w.dpi_context & 15) == (dpi_monitor & 15)) return w.dpi;
    return current_dpi();
}

inline void convert_placement(WindowPlacement& p, u32 from, u32 to) {
    if (from == to) return;
    auto point = [&](i32& x, i32& y) {
        if (x == -1 && y == -1) return;
        x = monitor_edge(x, from, to);
        y = monitor_edge(y, from, to);
    };
    point(p.min_x, p.min_y);
    point(p.max_x, p.max_y);
    p.normal = monitor_bounds(p.normal, from, to);
}

u32 resolve_initial_bounds(WindowInfo& w);
u64 show_window(Call&, u64 hwnd, int command);
}
