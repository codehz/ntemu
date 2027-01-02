#pragma once

#include <algorithm>
#include <cairo/cairo.h>
#include <memory>
#include <optional>
#include <vector>
#include "gdi_internal.hpp"
#include "surface.hpp"
#include "window.hpp"

namespace nt::gdi_detail {
// GDI32 updates these Win11 x64 DC_ATTR fields without entering win32k.
// Read them directly rather than caching selections.
struct Attr {
    u8 reserved[0x68];
    i32 mapping;
    u8 padding[0x1c];
    u32 dpi_scale;
    u8 padding8c[0x14];
    u64 brush, pen;
    u32 background, raw_background, text, raw_text, fill, raw_fill, stroke, raw_stroke;
    i32 graphics;
    u8 modes[1], opaque, pad[2];
    i32 x, y;
    u32 bk_mode;
    u8 other[0x2c];
    u32 alignment, raw_alignment;
    u8 reserved118[0x10];
    u64 font;
    i32 raw_x, wx, wy, ww, wh, vx, vy, vw, vh;
    u32 transform_flags;
    i32 brush_x, brush_y;
    u8 tail[1024-0x160];
};
static_assert(offsetof(Attr, dpi_scale) == 0x88);
static_assert(offsetof(Attr, font) == 0x128);
static_assert(offsetof(Attr, brush_x) == 0x158);
static_assert(sizeof(Attr) == 1024 && offsetof(Attr, transform_flags) == 0x154);

struct Box {
    i64 l, t, r, b;
    bool empty() const { return r <= l || b <= t; }
    Box intersect(Box a) const {
        return {std::max(l,a.l), std::max(t,a.t), std::min(r,a.r), std::min(b,a.b)};
    }
    Box shift(i64 x, i64 y) const { return {l+x,t+y,r+x,b+y}; }
};
struct Mapping {
    cairo_matrix_t world{1,0,0,1,0,0};
    std::optional<std::vector<WindowRect>> clip;
    // Cached only when both the system and the application have complex clips.
    std::vector<WindowRect> intersection;
};
struct SavedDC {
    Attr attr;
    u32 image, selected;
    Mapping mapping;
};
struct DC {
    Attr* attr;
    std::shared_ptr<Surface> target;
    u32 image;
    i64 x, y;
    Box clip;
    enum class Submit { Immediate, EndPaint, MenuOwner } submit = Submit::Immediate;
    bool screen = false;
    u32 selected = 0; // GDI32 writes DC_ATTR.font before NtGdiSelectFont.
    Mapping mapping{};
    std::vector<SavedDC> saved{};
    u64 hwnd = 0;
    u64 paint_cookie = 0;
    bool painted = false;
    i64 screen_x = 0, screen_y = 0;
    u32 dpi = 96;
    std::shared_ptr<const std::vector<WindowRect>> system_region{};
    u32 owned_region = 0;
    void intersect_system_region(std::shared_ptr<const std::vector<WindowRect>> region);
    const std::vector<WindowRect>* mask() const {
        if (!mapping.clip) return system_region.get();
        return system_region ? &mapping.intersection : &*mapping.clip;
    }
};

DC* lookup_dc(u64 h);
u32 save_dc(DC* dc);
bool restore_dc(DC* dc, i64 level);
}  // namespace nt::gdi_detail
