#pragma once
#include "frame_geometry.hpp"

namespace nt {
constexpr int menu_inset = 1 + 2; // Flat popup: outline plus two pixels of COLOR_MENU.
constexpr int menu_gutter = 23, menu_arrow = 18, menu_gap = 20;
constexpr int menu_tab_width(int pixels) { return 16 + pixels; }
constexpr int menu_row_height(bool separator) { return separator ? 7 : 22; }
struct MenuColumns {
    int caption = 0, shortcut = 0;
    void include(int left, int right) {
        if (left > caption) caption = left;
        if (right > shortcut) shortcut = right;
    }
    int width() const {
        return menu_gutter + caption + (shortcut ? menu_gap + shortcut : 0) + menu_arrow;
    }
};
constexpr u32 menu_info_action = 6;
constexpr u32 menu_default_action = 7, menu_hilite_action = 8;
constexpr u32 menu_style_mask = 0xfc000000;
constexpr u32 menu_break_mask = 0x60; // 0x20 MFT_MENUBARBREAK, 0x40 MFT_MENUBREAK
constexpr int menu_column_gap = 4; // 96-DPI gap between popup columns; clients scale by DPI

// Caller iterates items after the first, keeping x as the cursor on the
// current line. A break flag or an item that would overhang the available
// width starts a new line; an item wider than the line still gets its own
// line. At x == 0 a break is the start of a line, never a new one.
constexpr bool menu_new_line(int x, int width, int available, u32 type) {
    return x > 0 && ((type & menu_break_mask) || i64(x) + width > available);
}

inline u32 menu_row_count(const auto* items, u32 count) {
    u32 rows = 1;
    for (u32 i = 1; i < count; ++i)
        if (items[i].type & menu_break_mask) ++rows;
    return rows;
}
}  // namespace nt
