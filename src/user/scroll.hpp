#pragma once
#include "gdi/gdi.hpp"
#include "window.hpp"
#include "window_call.hpp"

namespace nt {
u64 track_scrollbar(Call&, const WindowInfo&, u32 hit, u64 point);
void restore_scroll_range(u64 hwnd);
u64 scroll_motion(Call&, u64 hwnd, u32 hit, u64 point);
u64 cancel_scrollbar(Call&, u64 hwnd);
u64 paint_scrollbars(Call&, const WindowInfo&, u64 result, WindowCompletion done = {}, FrameClip clip = {});
void paint_scroll_corner(u64 dc, int x, int y, int thickness);
bool tracking_theme_dc(Call&, u64 hwnd);
}  // namespace nt
