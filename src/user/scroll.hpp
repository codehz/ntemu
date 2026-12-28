#pragma once
#include "window.hpp"
#include "window_call.hpp"

namespace nt {
enum class ScrollArrow { None, Back, Forward };
ScrollArrow pressed_arrow(u64 hwnd, bool vertical);
struct ScrollLayout {
    int x, y, length, thickness, arrow, thumb, size;
    i32 min, max, pos;
};
bool scroll_layout(const WindowInfo&, bool vertical, ScrollLayout&);
u64 paint_scrollbars(Call&, const WindowInfo&, u64 result, WindowCompletion done = {});
void paint_scroll_arrow(const WindowInfo&, bool vertical, ScrollArrow);
void paint_scroll_corner(u64 dc, int x, int y);
void track_scroll(u64 hwnd, bool vertical, i32 pos, bool active);
}  // namespace nt
