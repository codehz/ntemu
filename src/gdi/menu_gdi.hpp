#pragma once

#include <cairo/cairo.h>
#include <string_view>
#include "nt.hpp"

namespace nt {
// Logical 96 DPI, top-left origin, COLORREF, UTF-16 underline index (-1 for none).
struct MenuExtent { i32 width, height; };
MenuExtent menu_text_extent(std::u16string_view text);
void menu_text_draw(cairo_t* cr, std::u16string_view text, int x, int y, u32 color, int underline);

// Use hwnd = 0 for measurement. The caller presents after releasing the DC.
u32 acquire_menu_dc(u64 hwnd, bool frame);
void menu_dc_color(u32 dc, u32 color);
void release_menu_dc(u32 dc);
}  // namespace nt
