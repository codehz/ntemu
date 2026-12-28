#pragma once
#include "nt.hpp"

namespace nt {
// COLORREF (00BBGGRR), indexed by COLOR_*; shared with GDI stock brushes.
enum class ColorMode : u32 { Default, Dark, HighContrast };
using SystemColors = u32[31];
const SystemColors& session_colors();
ColorMode session_color_mode();
bool system_dark();
inline constexpr SystemColors default_colors = {
    0xc8c8c8, 0x000000, 0xd1b499, 0xdbcdbf, 0xf0f0f0, 0xffffff, 0x646464,
    0x000000, 0x000000, 0x000000, 0xb4b4b4, 0xfcf7f4, 0xababab, 0xd77800,
    0xffffff, 0xf0f0f0, 0xa0a0a0, 0x6d6d6d, 0x000000, 0x000000, 0xffffff,
    0x696969, 0xe3e3e3, 0x000000, 0xe1ffff, 0x000000, 0xcc6600, 0xead1b9,
    0xf2e4d7, 0xd77800, 0xf0f0f0,
};
inline constexpr SystemColors dark_colors = {
    0x383838, 0x181818, 0x303030, 0x252525, 0x282828, 0x202020, 0x808080,
    0xf2f2f2, 0xf2f2f2, 0xffffff, 0x808080, 0x555555, 0x181818, 0x995000,
    0xffffff, 0x303030, 0x606060, 0xababab, 0xf2f2f2, 0xcccccc, 0x484848,
    0x101010, 0x404040, 0xffffff, 0x303030, 0x000000, 0xffce75, 0x303030,
    0x252525, 0x995000, 0x282828,
};
inline constexpr SystemColors contrast_colors = {
    0x000000, 0x000000, 0x800000, 0x000000, 0x000000, 0x000000, 0xffffff,
    0xffffff, 0xffffff, 0xffffff, 0xffffff, 0xffffff, 0x000000, 0x00ffff,
    0x000000, 0x000000, 0xffffff, 0x00ff00, 0xffffff, 0xffffff, 0xffffff,
    0xffffff, 0x000000, 0xffffff, 0x000000, 0x000000, 0xffff00, 0x800000,
    0x000000, 0x00ffff, 0x000000,
};

// Private monochrome brush following the 31 public SERVERINFO color brushes.
inline constexpr u32 gray_pattern_slot = 32 + 31;
inline constexpr u32 gray_pattern_brush = 0x900000 | gray_pattern_slot;
inline constexpr u32 focus_border = 1, default_caret_width = 1;

// USER32's compact DPI cache index -> SM_* index and logical pixels at 96 DPI.
struct SystemMetric {
    u32 index;
    i32 pixels;
    constexpr i32 scale(u32 dpi) const { return i32((pixels * u64(dpi) + 48) / 96); }
};
inline constexpr SystemMetric dpi_metrics[] = {
    {2,17}, {3,17}, {4,30}, {9,17}, {10,17}, {11,32}, {12,32}, {13,32}, {14,32},
    {15,20}, {20,17}, {21,17}, {30,42}, {31,29}, {32,4}, {33,4}, {28,136}, {29,46},
    {38,75}, {39,75}, {49,16}, {50,16}, {51,22}, {52,26}, {53,21}, {54,19}, {55,19},
    {71,15}, {72,15}, {92,4},
};
} // namespace nt
