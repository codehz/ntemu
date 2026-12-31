#pragma once

#include <cairo/cairo.h>
#include <string_view>
#include "nt.hpp"

namespace nt {
// Measure in canonical 96 DPI units; draw at the target DPI in target coordinates.
struct MenuExtent { i32 width, height; };
struct WindowRect;
bool menu_brush(u32 dc, u64 brush, WindowRect bounds);
bool menu_bitmap(u32 dc, u64 bitmap, WindowRect slot, u32 ink);
MenuExtent menu_text_extent(std::u16string_view text);
int menu_text_height(u32 dpi);
void menu_text_draw(cairo_t* cr, std::u16string_view text, int x, int y, u32 color, int underline, u32 dpi);

// Use hwnd = 0 for measurement. The caller presents after releasing the DC.
u32 acquire_menu_dc(u64 hwnd, bool frame, u32 dpi);
u32 begin_menu_dc(u32 dc, u32 dpi);
void end_menu_dc(u32 dc, u32 level);
void menu_dc_color(u32 dc, u32 color);
void release_menu_dc(u32 dc);
}  // namespace nt
