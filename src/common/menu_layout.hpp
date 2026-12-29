#pragma once
#include "frame_geometry.hpp"

namespace nt {
constexpr int menu_inset = 1 + 2; // Flat popup: outline plus two pixels of COLOR_MENU.
constexpr int menu_gutter = 23, menu_arrow = 18, menu_gap = 20;
constexpr int menu_tab_width(int pixels) { return 16 + pixels; }
constexpr int menu_row_height(bool separator) { return separator ? 7 : menu_height; }
struct MenuColumns {
    int caption = 0, shortcut = 0;
    void include(int left, int right) {
        if (left > caption) caption = left;
        if (right > shortcut) shortcut = right;
    }
    int width(int gutter = menu_gutter) const {
        return gutter + caption + (shortcut ? menu_gap + shortcut : 0) + menu_arrow;
    }
};
constexpr u32 menu_info_action = 6;
constexpr u32 menu_style_mask = 0xfc000000;
}  // namespace nt
