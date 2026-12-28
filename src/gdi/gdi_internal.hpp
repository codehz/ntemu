#pragma once

#include "gdi.hpp"
#include "gdi_font.hpp"
#include <algorithm>
#include <cairo/cairo.h>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>
#include "dib.hpp"
#include "kernel_client.hpp"
#include "surface.hpp"
#include "syscall.hpp"

namespace nt {
namespace gdi_detail {
// GDI32 updates these Win11 x64 DC_ATTR fields without entering win32k.
// Read them directly rather than caching selections.
struct Attr {
    u8 reserved[0x68];
    i32 mapping;
    u8 padding[0x34];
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
    u8 tail[1024-0x158];
};
static_assert(offsetof(Attr, font) == 0x128);
static_assert(sizeof(Attr) == 1024 && offsetof(Attr, transform_flags) == 0x154);
constexpr u32 dc_type = 1, bitmap = 5, font_type = 10, brush = 16, pen = 48;
constexpr u32 white = 0xffffff, invalid = 0xffffffff;
constexpr u32 region_type = 4;

struct Box {
    i64 l, t, r, b;
    bool empty() const { return r <= l || b <= t; }
    Box intersect(Box a) const {
        return {std::max(l,a.l), std::max(t,a.t), std::min(r,a.r), std::min(b,a.b)};
    }
    Box shift(i64 x, i64 y) const { return {l+x,t+y,r+x,b+y}; }
};
using Region = std::vector<WindowRect>;
struct Mapping {
    cairo_matrix_t world{1,0,0,1,0,0};
    std::optional<Region> clip;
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
    bool paint = false;
    bool screen = false;
    u32 selected = 0; // GDI32 writes DC_ATTR.font before NtGdiSelectFont.
    Mapping mapping{};
    std::vector<SavedDC> saved{};
    u64 hwnd = 0;
    i64 screen_x = 0, screen_y = 0;
};
struct RegionAttr {
    u32 flags, complexity;
    WindowRect bounds;
};
struct GdiObject {
    u32 color = 0;
    int width = 1, height = 1;
    std::vector<u32> bits;
    bool monochrome = false;
    std::unique_ptr<DibStorage> dib;
    std::unique_ptr<DC> dc;
    std::vector<WindowRect> rects;
    RegionAttr* region = nullptr;
    std::unique_ptr<LogFont> font;
};

// The process-wide object table lives in nt_gdi.cpp. Hold lock while using
// these handles, attribute pools and pointers returned by lookups.
extern std::mutex lock;
extern u32 stock[22];
extern std::vector<RegionAttr*> free_regions;

u64 allocate(u64 bytes);
GdiObject* find(u64 h, u32 type);
DC* lookup_dc(u64 h);
u32 create(u32 type, GdiObject o);
bool remove_object(u32 h);
u32 make_bitmap(i32 width, i32 height, u64 data);

u64 shape_error(u32 error);
u32 complexity(const Region& r);
void publish_region(GdiObject& o);
const Region* source_region(u32 h, WindowReply& storage);
bool set_rect(Region& r, i32 l, i32 t, i32 right, i32 bottom);
bool combine_regions(Region& dest, const Region& a, const Region& b, u32 mode);
}  // namespace gdi_detail
}  // namespace nt
