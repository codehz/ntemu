#pragma once
#include "window.hpp"
#include "window_call.hpp"

namespace nt {
u64 track_scrollbar(Call&, const WindowInfo&, u32 hit, u64 point);
u64 cancel_scrollbar(Call&, u64 hwnd);
u64 paint_scrollbars(Call&, const WindowInfo&, u64 result, WindowCompletion done = {});
void paint_scroll_corner(u64 dc, int x, int y, int thickness);
bool tracking_theme_dc(Call&, u64 hwnd);
void paint_thin_scrollbar(u64 dc, bool vertical, int x, int y, int extent, int width, int start, int length);
}  // namespace nt
