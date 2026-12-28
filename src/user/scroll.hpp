#pragma once
#include "window.hpp"

namespace nt {
enum class ScrollArrow { None, Back, Forward };
ScrollArrow pressed_arrow(u64 hwnd, bool vertical);
struct ScrollLayout {
    int x, y, length, thickness, arrow, thumb, size;
    i32 min, max, pos;
};
bool scroll_layout(const WindowInfo&, bool vertical, ScrollLayout&);
void paint_scrollbars(const WindowInfo&);
void track_scroll(u64 hwnd, bool vertical, i32 pos, bool active);
}  // namespace nt
