#pragma once

#include "nt.hpp"

namespace nt {
struct LogFont {
    i32 height, width, escapement, orientation, weight;
    u8 italic, underline, strike, charset, precision, clip, quality, pitch;
    char16_t face[32];
};
struct TextMetric {
    i32 height, ascent, descent, internal, external, average, maximum, weight, overhang, xdpi, ydpi;
    char16_t first, last, replacement, space;
    u8 italic, underline, strike, pitch, charset, padding[3];
};
static_assert(sizeof(LogFont) == 92 && sizeof(TextMetric) == 60);

// Win11 zh-CN SYSTEM_FONT is a bitmap font. Its cell and dialog units
// differ from the proportional 9pt message font used by MessageBox.
inline constexpr LogFont system_font{16,7,0,0,700,0,0,0,134,1,2,2,0x22,u"System"};
inline constexpr TextMetric system_text_metric{
    16,13,3,0,0,7,14,700,0,96,96,0x20,0xffff,0x20ac,0x20,0,0,0,0x21,134,{}};
inline constexpr int font_px(int n, u32 dpi) { return int((u64(n)*dpi + 48)/96); }
inline constexpr TextMetric scaled_system_metric(u32 dpi) {
    auto m = system_text_metric;
    m.height = font_px(m.height, dpi);
    m.ascent = font_px(m.ascent, dpi);
    m.descent = m.height - m.ascent;
    m.average = font_px(m.average, dpi);
    m.maximum = font_px(m.maximum, dpi);
    m.xdpi = m.ydpi = dpi;
    return m;
}
inline constexpr LogFont icon_font(u32 dpi) {
    return {-font_px(12,dpi),0,0,0,400,0,0,0,1,0,0,0,0,u"Segoe UI"};
}
inline constexpr LogFont message_font(u32 dpi) {
    return {-font_px(12,dpi),0,0,0,400,0,0,0,1,0,0,0,0,u"Microsoft YaHei UI"};
}
// Win11 zh-CN NONCLIENTMETRICS uses the message face and size for menus.
inline constexpr LogFont menu_font(u32 dpi) { return message_font(dpi); }
inline constexpr int message_char_width(u32 dpi) { return font_px(7, dpi); }

// Fixed stock slots following the system brushes, identical in every process.
inline constexpr u32 message_font_slot = 64;
inline constexpr u32 dpi_rows = 18;
inline constexpr u32 row_dpi(u32 row, u32 primary) { return row ? 72 + row*24 : primary; }
inline constexpr u32 stock_font_handle(u32 slot) { return 0x8a0000 | slot; }
}  // namespace nt
