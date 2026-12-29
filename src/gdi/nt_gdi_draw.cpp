#include <cmath>
#include <tuple>
#include <tuple>
#include "csr.hpp"
#include "frame_geometry.hpp"
#include "dpi.hpp"
#include "gdi.hpp"
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "raster_line.hpp"
#include "raster_clip.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "system_colors.hpp"
#include "user/scroll.hpp"
#include "vm.hpp"

namespace nt {
namespace gdi_detail {
namespace {
NTSYS(NtGdiGetNearestColor) {
    auto guard = lock_gdi();
    // Our true-color display represents every RGB component exactly.
    return lookup_dc(c.arg(0)) ? c.arg32(1) & white : invalid;
}
NTSYS(NtGdiGetPixel) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return invalid;
    Raster in(*d);
    auto [x,y] = in.map(i32(c.arg32(1)), i32(c.arg32(2)));
    return in.visible(x,y) ? swap_rb(*in.at(x,y)) : invalid;
}
NTSYS(NtGdiSetPixel) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return invalid;
    Raster out(*d);
    auto [x,y] = out.map(i32(c.arg32(1)), i32(c.arg32(2)));
    if (!out.visible(x,y)) return invalid;
    Box b{x,y,x+1,y+1};
    *out.at(x,y) = swap_rb(c.arg32(3));
    out.damage(b);
    return c.arg32(3) & white;
}

u32 color(DC& d, u64 h, u32 type) {
    if (h == stock_object(18)) return d.attr->fill;
    if (h == stock_object(19)) return d.attr->stroke;
    auto o = lookup_paint(h, type);
    return o ? o->color : invalid;
}
}  // namespace

bool realize_brush(RasterOp& op, DC& d, u64 h) {
    if (!op.needs_pattern()) return true;
    auto value = color(d,h,brush);
    if (value == invalid) return false;
    op.brush.solid = swap_rb(value);
    auto tile = lookup_paint(h,brush);
    if (tile && !tile->bits.empty()) {
        op.brush = {0,tile->bits.data(),tile->width,tile->height,tile->monochrome,
                    swap_rb(d.attr->text),swap_rb(d.attr->background)};
    }
    return true;
}

static bool pattern_device(DC& d, Raster& out, Box b, u32 rop, u64 h) {
    b = b.intersect(d.clip);
    if (b.empty()) return true;
    u8 code = rop >> 16;
    RasterOp op{code,code};
    if (op.needs_source()) return false;
    if (!realize_brush(op,d,h)) return h == stock_object(5);
    ScanClip clip{d.mapping.clip ? &*d.mapping.clip : nullptr};
    bool constant = !op.brush.pixels && (code == 0xf0 || code == 0 || code == 0xff);
    for (i64 y = b.t; y < b.b; ++y) {
        clip.row(y,b.l,b.r,false,[&](i64 left, i64 right) {
            auto pixel = out.at(left,y);
            if (constant) std::fill_n(pixel,right-left,op.apply(0,0,0,0));
            else for (i64 x = left; x < right; ++x, ++pixel)
                *pixel = op.apply(x-d.attr->brush_x,y-d.attr->brush_y,0,*pixel);
        });
    }
    out.damage(b);
    return true;
}
bool pattern(DC& d, Box b, u32 rop, u64 h) {
    Raster out(d);
    return pattern_device(d, out, mapped_box(out.transform, b), rop, h);
}

// A child can ask its parent to erase into a translated buffer DC. The
// system clip already describes device pixels, not parent logical units.
static bool fill_background(DC& d, u64 brush_handle) {
    Raster out(d);
    return pattern_device(d, out, d.clip, 0x00f00021, brush_handle);
}

Box blit_box(Call& c) {
    i64 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    return {x,y,x+i32(c.arg32(3)),y+i32(c.arg32(4))};
}

namespace {
u32 control_brush(DC& d, u32 message) {
    const auto& system_colors = session_colors();
    auto& a = *d.attr;
    u32 index = (message == 0x133 || message == 0x134) ? 5 : 15;
    u32 text = 8; // COLOR_WINDOWTEXT
    if (message == 0x137) { // WM_CTLCOLORSCROLLBAR on a true-color display
        index = 20; // COLOR_BTNHIGHLIGHT
        if (system_colors[20] != system_colors[0] || system_colors[20] == system_colors[5]) {
            a.background = a.raw_background = system_colors[20];
            a.text = a.raw_text = system_colors[15]; // COLOR_BTNFACE
            return gray_pattern_brush;
        }
        text = 18; // COLOR_BTNTEXT
    }
    a.background = a.raw_background = system_colors[index];
    a.text = a.raw_text = system_colors[text];
    return ((brush | 128) << 16) | (32 + index);
}
NTSYS(NtUserFillWindow) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(2));
    if (!d) return 0;
    auto b = c.arg(3);
    if (b < 7) b = control_brush(*d, 0x132 + b);
    return fill_background(*d, b);
}

NTSYS(NtGdiPatBlt) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    return d && pattern(*d, blit_box(c), c.arg32(5), d->attr->brush);
}
NTSYS(NtGdiPolyPatBlt) {
    struct Pat { i32 x, y, w, h; u64 brush; };
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    u32 count = c.arg32(3);
    if (!d || !AddressSpace::get().readable(c.arg(2), count * sizeof(Pat))) return 0;
    auto p = gp<Pat>(c.arg(2));
    for (u32 i = 0; i < count; ++i, ++p) {
        Box b{p->x,p->y,i64(p->x)+p->w,i64(p->y)+p->h};
        if (!pattern(*d,b,c.arg32(1),p->brush)) return 0;
    }
    return 1;
}

// USER32 selects a five-image strip per control (normal, checked,
// pushed/inactive, pushed checked, inactive checked). The radio mask
// precedes the strips; composite the circle directly over its background.
constexpr u32 radio_mask = 0x47, check_base = 0x48, radio_base = 0x4d, mixed_base = 0x52;

// Win11 OEM arrow strips: up, down, right, left; four states per direction.
constexpr u32 arrow_base = 0x2e;
bool scroll_image(u32 image) { return image >= arrow_base && image < arrow_base + 16; }

void draw_arrow(DC& d, i64 x, i64 y, int length, bool vertical, bool back, bool pushed, bool disabled) {
    Raster out(d);
    int width = length, height = length;
    Box box{x, y, x + width, y + height};
    auto bounds = box.intersect(d.clip);
    int radius = std::min(width, height) / 4;
    const auto& system_colors = session_colors();
    for (auto j = bounds.t; j < bounds.b; ++j) {
        for (auto i = bounds.l; i < bounds.r; ++i) {
            if (!out.visible(i, j)) continue;
            int dx = i - x, dy = j - y;
            int light = std::min(dx, dy), dark = std::min(width - 1 - dx, height - 1 - dy);
            int color = 15; // COLOR_BTNFACE
            if (!light || !dark) color = pushed ? 16 : !dark ? 21 : 20;
            else if (!pushed && dark == 1) color = 16;
            else {
                int along = (vertical ? dy : dx) - pushed, across = (vertical ? dx : dy) - pushed;
                int depth = (back ? along : length - 1 - along) - (length - radius - 1) / 2;
                if (depth <= radius && std::abs(across - length / 2) <= depth)
                    color = disabled ? 17 : 18;
            }
            *out.at(i, j) = swap_rb(system_colors[color]);
        }
    }
    out.damage(bounds);
}

int indicator_size(u32 image, u32 dpi) {
    if (scroll_image(image)) return frame_px(scroll_thickness, dpi);
    if (image < radio_mask || image >= mixed_base + 5) return 0;
    return frame_px(15, dpi); // SM_CXMENUCHECK
}

NTSYS(NtUserGetOemBitmapSize) {
    int side = indicator_size(c.arg32(0), current_dpi());
    if (!side || !AddressSpace::get().writable(c.arg(1), 8)) return 0;
    auto size = gp<i32>(c.arg(1));
    size[0] = size[1] = side;
    return 1;
}

NTSYS(NtUserBitBltSysBmp) {
    u32 image = c.arg32(3);
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    int side = indicator_size(image, d->dpi);
    if (!side) return 0;
    if (d->clip.empty()) return 1;
    if (scroll_image(image)) {
        u32 direction = (image - arrow_base) / 4, state = (image - arrow_base) % 4;
        bool vertical = direction < 2, back = direction == 0 || direction == 3;
        auto [x, y] = Raster(*d).map(i32(c.arg32(1)), i32(c.arg32(2)));
        draw_arrow(*d, x, y, side, vertical, back, state == 1, state == 3);
        return 1;
    }
    Canvas out(*d);
    auto [x, y] = out.map(i32(c.arg32(1)), i32(c.arg32(2)));
    auto cr = out.cr;
    cairo_translate(cr, x, y);
    cairo_scale(cr, side / 15., side / 15.);
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_DEFAULT);
    bool radio = image == radio_mask || (image >= radio_base && image < mixed_base);
    u32 state = image == radio_mask ? 0 : (image - check_base) % 5;
    const auto& system_colors = session_colors();
    if (radio) cairo_arc(cr, 7.5, 7.5, 6, 0, 2 * M_PI);
    else cairo_rectangle(cr, 1.5, 1.5, 12, 12);
    out.source(system_colors[state >= 2 ? 15 : 5]);
    cairo_fill_preserve(cr);
    cairo_set_line_width(cr, 1);
    out.source(system_colors[state == 2 || state == 4 ? 16 : 21]);
    cairo_stroke(cr);
    out.source(system_colors[state == 4 ? 17 : 18]);
    if (image >= mixed_base) {
        cairo_rectangle(cr, 4, 6, 7, 3);
        cairo_fill(cr);
    } else if (state == 1 || state >= 3) {
        if (radio) {
            cairo_arc(cr, 7.5, 7.5, 3, 0, 2 * M_PI);
            cairo_fill(cr);
        } else {
            cairo_set_line_width(cr, 2);
            cairo_move_to(cr, 3.5, 7.5);
            cairo_line_to(cr, 6.5, 10.5);
            cairo_line_to(cr, 11.5, 4.5);
            cairo_stroke(cr);
        }
    }
    return out.finish({x, y, x + side, y + side});
}

enum class Primitive { Rectangle, Ellipse, Line };
bool primitive(Call& c, Primitive kind) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return false;
    auto& a = *d->attr;
    i64 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    bool line = kind == Primitive::Line;
    i64 r = line ? std::exchange(a.x,x) : i32(c.arg32(3));
    i64 b = line ? std::exchange(a.y,y) : i32(c.arg32(4));
    if (d->clip.empty()) return true;
    auto p = lookup_paint(a.pen, pen);
    auto edge = color(*d,a.pen,pen);
    int w = p && edge != invalid ? p->width : 0;
    if (line && !w) return true;
    if (line && w == 1) {
        Raster raster(*d);
        if (!raster.transform.xy && !raster.transform.yx) {
            auto [x0,y0] = raster.map(r,b);
            auto [x1,y1] = raster.map(x,y);
            auto clip = d->clip;
            u32 pixel = swap_rb(edge);
            cosmetic_line(x0,y0,x1,y1,clip.l,clip.t,clip.r,clip.b,[&](i64 i, i64 j) {
                if (raster.visible(i,j)) *raster.at(i,j) = pixel;
            });
            raster.damage({std::min(x0,x1),std::min(y0,y1),std::max(x0,x1)+1,std::max(y0,y1)+1});
            return true;
        }
    }
    Canvas out(*d);
    bool rotated = out.transform.xy || out.transform.yx;
    if (rotated) cairo_transform(out.cr,&out.transform);
    else {
        std::tie(x,y) = out.map(x,y);
        std::tie(r,b) = out.map(r,b);
    }
    auto cr = out.cr;
    if (line) {
        double length = std::hypot(double(x-r),double(y-b));
        if (!length) return true;
        double ox = .5 - (x-r)*.5/length, oy = .5 - (y-b)*.5/length;
        cairo_move_to(cr,r+ox,b+oy);
        cairo_line_to(cr,x+ox,y+oy);
    } else {
        if (x > r) std::swap(x,r);
        if (y > b) std::swap(y,b);
        if (x == r || y == b) return true;
        double inset = w ? .5 : 0;
        if (kind == Primitive::Ellipse && r-x > 1 && b-y > 1) {
            cairo_save(cr);
            cairo_translate(cr,(r+x)*.5,(b+y)*.5);
            cairo_scale(cr,(r-x)*.5-inset,(b-y)*.5-inset);
            cairo_arc(cr,0,0,1,0,2*M_PI);
            cairo_restore(cr);
        } else cairo_rectangle(cr,x+inset,y+inset,r-x-2*inset,b-y-2*inset);
        auto fill = color(*d,a.brush,brush);
        if (fill != invalid) {
            out.source(fill);
            cairo_fill_preserve(cr);
        }
    }
    if (w) {
        out.source(edge);
        cairo_set_line_width(cr,w);
        cairo_stroke(cr);
    }
    if (rotated) return out.finish(d->clip);
    return out.finish({std::min(x,r)-w,std::min(y,b)-w,std::max(x,r)+w+1,std::max(y,b)+w+1});
}
NTSYS(NtGdiRectangle) { return primitive(c,Primitive::Rectangle); }
NTSYS(NtGdiEllipse) { return primitive(c,Primitive::Ellipse); }
NTSYS(NtGdiLineTo) { return primitive(c,Primitive::Line); }
}  // namespace
}  // namespace gdi_detail

using namespace gdi_detail;

bool erase_background(u64 dc, u64 background) {
    auto guard = lock_gdi();
    auto d = lookup_dc(dc);
    if (!d || !background) return false;
    // WNDCLASS accepts both HBRUSH and COLOR_* + 1.
    if (background <= std::size(default_colors)) background = ((brush | 128) << 16) | (31 + background);
    return fill_background(*d, background);
}

void paint_thin_scrollbar(u64 dc, bool vertical, int x, int y, int extent, int width, int start, int length) {
    auto guard = lock_gdi();
    auto d = lookup_dc(dc);
    if (!d || d->clip.empty()) return;
    Canvas out(*d);
    auto cr = out.cr;
    const auto& colors = session_colors();
    out.source(colors[15]);
    cairo_paint(cr);
    cairo_translate(cr, x, y);
    if (!vertical) {
        cairo_rotate(cr, -M_PI_2);
        cairo_translate(cr, -width, 0);
    }
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_GRAY);
    out.source(colors[17]);
    double center = width * .5, unit = width / 17.;
    if (extent >= 2 * width) {
        for (int sign : {-1, 1}) {
            double cy = sign < 0 ? center : extent - center;
            cairo_move_to(cr, center, cy + sign * 2.5 * unit);
            cairo_line_to(cr, center - 4 * unit, cy - sign * 1.5 * unit);
            cairo_line_to(cr, center + 4 * unit, cy - sign * 1.5 * unit);
            cairo_close_path(cr);
        }
        cairo_fill(cr);
    }
    if (length) {
        double radius = std::min(1.5 * unit, length * .5);
        cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
        cairo_set_line_width(cr, 2 * radius);
        cairo_move_to(cr, center, start + radius);
        cairo_line_to(cr, center, start + length - radius);
        cairo_stroke(cr);
    }
    out.finish(d->clip);
}

void paint_scroll_corner(u64 dc, int x, int y, int thickness) {
    auto guard = lock_gdi();
    if (auto d = lookup_dc(dc)) {
        Box box{x, y, x + thickness, y + thickness};
        pattern(*d, box, 0x00f00021, ((brush | 128) << 16) | (32 + 15)); // COLOR_BTNFACE
    }
}

void paint_child_border(u64 hwnd, int width, int height, int border, u32 exstyle) {
    // A child has no surface of its own. Its window DC includes the frame
    // and is clipped to the client area of every ancestor.
    auto dc = acquire_dc(hwnd, true);
    if (!dc) return;
    auto guard = lock_gdi();
    auto d = lookup_dc(dc);
    if (!d) return;
    Raster out(*d);
    const auto& system_colors = session_colors();
    auto fill = [&](Box box, unsigned index) {
        auto b = d->clip.intersect(box);
        if (b.empty()) return;
        auto pixel = swap_rb(system_colors[index]);
        for (auto y = b.t; y < b.b; ++y) std::fill_n(out.at(b.l, y), b.r - b.l, pixel);
    };
    for (int i = 0; i < border && 2*i < std::min(width, height); ++i) {
        int right = width - i, bottom = height - i;
        unsigned dark = 6, light = 6; // COLOR_WINDOWFRAME
        if ((exstyle & 0x200) && i >= border - 2) { // WS_EX_CLIENTEDGE
            dark = i == border - 2 ? 16 : 21;
            light = i == border - 2 ? 20 : 15;
        } else if (exstyle & 0x20000) { // WS_EX_STATICEDGE
            dark = 16;
            light = 20;
        }
        fill({i, i, right, i+1}, dark);
        fill({i, i+1, i+1, bottom}, dark);
        fill({i+1, bottom-1, right, bottom}, light);
        fill({right-1, i+1, right, bottom-1}, light);
    }
    out.damage(d->clip);
    remove_object(u32(dc));
}

u64 default_control_brush(u64 dc, u32 message) {
    auto guard = lock_gdi();
    auto d = lookup_dc(dc);
    return d ? control_brush(*d, message) : 0;
}
}  // namespace nt
