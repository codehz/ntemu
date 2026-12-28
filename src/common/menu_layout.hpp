#pragma once
#include "frame_geometry.hpp"

namespace nt {
constexpr int menu_row = 24;
constexpr int menu_tab_width(int length) { return 20 + length * 9; }
constexpr int menu_popup_min_width = 180;
constexpr int menu_popup_padding = 32;
constexpr u32 menu_info_action = 6;
constexpr u32 menu_style_mask = 0xfc000000;
}  // namespace nt
