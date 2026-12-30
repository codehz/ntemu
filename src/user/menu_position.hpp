#pragma once
#include <algorithm>
#include <span>
#include "csr.hpp"
#include "position.hpp"
#include "abi/user_shared.hpp"

namespace nt {
namespace menu_position {
// Anchors and popup sizes are already in the owner's coordinate space.
inline void place(std::span<const UserMonitor> monitors, int& x, int& y,
                  int width, int height, u32 flags, int parent_width, u32 dpi = 0) {
    // An exclusive parent edge on a monitor seam belongs to the parent's side.
    const i64 px = i64(x) - (parent_width > 0);
    const i64 py = y;
    UserWindow::Rect work{};
    unsigned __int128 best = -1;
    for (const auto& monitor : monitors) {
        auto b = dpi ? monitor_bounds(monitor.bounds, monitor.dpi, dpi) : monitor.bounds;
        if (b.left >= b.right || b.top >= b.bottom) continue;
        i64 dx = px - std::clamp<i64>(px, b.left, b.right - 1);
        i64 dy = py - std::clamp<i64>(py, b.top, b.bottom - 1);
        auto distance = __int128(dx) * dx + __int128(dy) * dy;
        if (static_cast<unsigned __int128>(distance) >= best) continue;
        best = distance;
        work = dpi ? monitor_bounds(monitor.work, monitor.dpi, dpi) : monitor.work;
        if (work.left >= work.right || work.top >= work.bottom) work = b;
        if (!distance) break;
    }

    i64 left = x, top = y;
    if (parent_width > 0) {
        // If neither side fits, clamp on the side hiding less of the parent.
        i64 right_space = i64(work.right) - x;
        i64 left_space = i64(x) - parent_width - work.left;
        bool rtl = flags & 0x8000; // TPM_LAYOUTRTL
        if (rtl ? (left_space >= width || left_space >= right_space)
                : (right_space < width && left_space > right_space))
            left -= i64(parent_width) + width;
    } else {
        if (flags & 0x08) left -= width;          // TPM_RIGHTALIGN
        else if (flags & 0x04) left -= width / 2; // TPM_CENTERALIGN
        if (flags & 0x20) top -= height;          // TPM_BOTTOMALIGN
        else if (flags & 0x10) top -= height / 2; // TPM_VCENTERALIGN
    }
    if (work.left >= work.right) return;
    // Oversized menus keep their leading edge and first row reachable.
    x = std::max<i64>(work.left, std::min(left, i64(work.right) - width));
    y = std::max<i64>(work.top, std::min(top, i64(work.bottom) - height));
}
}  // namespace menu_position

inline void place_menu(int& x, int& y, int width, int height, u32 flags, int parent_width, u32 dpi) {
    auto view = user_view();
    if (!view) return;
    auto count = std::min(view->display.count, UserShared::monitor_limit);
    menu_position::place({view->monitors, count}, x, y, width, height, flags, parent_width, dpi);
}
}  // namespace nt
