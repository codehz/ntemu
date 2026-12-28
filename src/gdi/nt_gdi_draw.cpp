#include <cmath>
#include <tuple>
#include <tuple>
#include "csr.hpp"
#include "gdi.hpp"
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "system_colors.hpp"
#include "user/scroll.hpp"
#include "user_table.hpp"
#include "vm.hpp"

namespace nt {
namespace gdi_detail {
namespace {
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

bool pattern(DC& d, Box b, u32 rop, u64 h) {
    Raster out(d);
    b = mapped_box(out.transform,b).intersect(d.clip);
    if (b.empty()) return true;
    u32 value;
    auto tile = lookup_paint(h, brush);
    switch (rop) {
        case 0x005a0049: // PATINVERT
        case 0x00f00021: // PATCOPY
            value = color(d,h,brush);
            if (value == invalid) return h == stock_object(5);
            break;
        case 0x00000042: value = 0; tile = nullptr; break;
        case 0x00ff0062: value = white; tile = nullptr; break;
        default: return false;
    }
    auto fill = [&](Box v) {
        if (v.empty()) return;
        bool invert = rop == 0x005a0049;
        for (i64 y = v.t; y < v.b; ++y) {
            auto pixel = out.at(v.l, y);
            if (!tile || tile->bits.empty()) {
                if (!invert) std::fill_n(pixel, v.r - v.l, swap_rb(value));
                else for (i64 x = v.l; x < v.r; ++x) *pixel++ ^= swap_rb(value);
                continue;
            }
            auto row = tile->bits.data() + (y % tile->height) * tile->width;
            for (i64 x = v.l; x < v.r; ++x, ++pixel) {
                auto p = row[x % tile->width];
                if (tile->monochrome) p = swap_rb(p ? d.attr->background : d.attr->text);
                if (invert) *pixel ^= p & white;
                else *pixel = p;
            }
        }
    };
    if (d.mapping.clip) {
        for (auto r : *d.mapping.clip) fill(b.intersect({r.left,r.top,r.right,r.bottom}));
    } else fill(b);
    out.damage(b);
    return true;
}
Box blit_box(Call& c) {
    i64 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    return {x,y,x+i32(c.arg32(3)),y+i32(c.arg32(4))};
}

namespace {
u32 control_brush(DC& d, u32 message) {
    // WM_CTLCOLOREDIT and WM_CTLCOLORLISTBOX use COLOR_WINDOW;
    // the other classic controls share COLOR_BTNFACE with the dialog.
    u32 index = message == 0x133 || message == 0x134 ? 5 : 15;
    auto& a = *d.attr;
    a.background = a.raw_background = system_colors[index];
    a.text = a.raw_text = system_colors[8]; // COLOR_WINDOWTEXT
    return ((brush | 128) << 16) | (32 + index);
}
NTSYS(NtUserFillWindow) {
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(2));
    if (!d) return 0;
    auto b = c.arg(3);
    if (b < 7) b = control_brush(*d, 0x132 + b);
    return pattern(*d, d->clip, 0x00f00021, b);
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

int indicator_size(u32 image) {
    if (image < radio_mask || image >= mixed_base + 5) return 0;
    auto view = user_view();
    return view ? view->metrics[71] : 0; // SM_CXMENUCHECK
}

NTSYS(NtUserGetOemBitmapSize) {
    int side = indicator_size(c.arg32(0));
    if (!side || !AddressSpace::get().writable(c.arg(1), 8)) return 0;
    auto size = gp<i32>(c.arg(1));
    size[0] = size[1] = side;
    return 1;
}

NTSYS(NtUserBitBltSysBmp) {
    u32 image = c.arg32(3);
    int side = indicator_size(image);
    if (!side) return 0;
    auto guard = lock_gdi();
    auto d = lookup_dc(c.arg(0));
    if (!d) return 0;
    if (d->clip.empty()) return 1;
    Canvas out(*d);
    auto [x, y] = out.map(i32(c.arg32(1)), i32(c.arg32(2)));
    auto cr = out.cr;
    cairo_translate(cr, x, y);
    cairo_scale(cr, side / 15., side / 15.);
    cairo_set_antialias(cr, CAIRO_ANTIALIAS_DEFAULT);
    bool radio = image == radio_mask || (image >= radio_base && image < mixed_base);
    u32 state = image == radio_mask ? 0 : (image - check_base) % 5;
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
    Canvas out(*d);
    bool rotated = out.transform.xy || out.transform.yx;
    if (rotated) cairo_transform(out.cr,&out.transform);
    else {
        std::tie(x,y) = out.map(x,y);
        std::tie(r,b) = out.map(r,b);
    }
    auto cr = out.cr;
    auto p = lookup_paint(a.pen, pen);
    auto edge = color(*d,a.pen,pen);
    int w = p && edge != invalid ? p->width : 0;
    if (line) {
        // A cosmetic LineTo includes the starting pixel but not the endpoint.
        if (!w) return true;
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
    if (background <= std::size(system_colors)) background = ((brush | 128) << 16) | (31 + background);
    return pattern(*d, d->clip, 0x00f00021, background);
}

void paint_scrollbars(const WindowInfo& w) {
    ScrollLayout h{}, v{};
    bool horizontal = scroll_layout(w, false, h);
    bool vertical = scroll_layout(w, true, v);
    if (!horizontal && !vertical) return;

    auto dc = acquire_dc(w.hwnd, true);
    if (!dc) return;
    auto guard = lock_gdi();
    auto d = lookup_dc(dc);
    if (!d) return;
    Raster out(*d);
    // Compare final colors, not intermediate fills: moving a thumb should
    // neither publish the other bar nor damage the client between them.
    auto draw = [&](Box bounds, auto color) {
        auto b = bounds.intersect(d->clip);
        if (b.empty()) return;
        Box dirty{b.r, b.b, b.l, b.t};
        for (auto y = b.t; y < b.b; ++y) {
            auto row = out.at(b.l, y);
            for (auto x = b.l; x < b.r; ++x) {
                auto pixel = swap_rb(system_colors[color(int(x - bounds.l), int(y - bounds.t))]);
                auto& dest = row[x - b.l];
                if ((dest & 0xffffff) == pixel) continue;
                dest = pixel;
                dirty.l = std::min(dirty.l, x);
                dirty.r = std::max(dirty.r, x + 1);
                dirty.t = std::min(dirty.t, y);
                dirty.b = y + 1;
            }
        }
        out.damage(dirty);
    };
    auto bar = [&](const ScrollLayout& s, bool vert) {
        int width = vert ? s.thickness : s.length;
        int height = vert ? s.length : s.thickness;
        auto pressed = pressed_arrow(w.hwnd, vert);
        draw({s.x, s.y, s.x + width, s.y + height}, [&](int x, int y) {
            int along = vert ? y : x, across = vert ? x : y;
            bool first = along < s.arrow, last = along >= s.length - s.arrow;
            if (!first && !last && (along < s.thumb || along >= s.thumb + s.size))
                return 0; // COLOR_SCROLLBAR
            int len = first || last ? s.arrow : s.size;
            int offset = along - (first ? 0 : last ? s.length - s.arrow : s.thumb);
            bool pushed = (first && pressed == ScrollArrow::Back) || (last && pressed == ScrollArrow::Forward);
            int light = std::min(offset, across);
            int dark = std::min(len - 1 - offset, s.thickness - 1 - across);
            if (pushed) {
                if (!light || !dark) return 16; // Flat inset edge, glyph shifted down and right.
                --offset;
                --across;
            } else {
                if (!dark) return 21; // COLOR_3DDKSHADOW
                if (!light) return 20; // COLOR_3DHIGHLIGHT
                if (dark == 1) return 16; // COLOR_3DSHADOW
            }
            if (first || last) {
                int radius = std::min(len, s.thickness) / 4;
                int depth = (first ? offset : len - 1 - offset) - (len - radius - 1) / 2;
                if (depth <= radius && std::abs(across - s.thickness / 2) <= depth)
                    return s.max > s.min && !(w.style & 0x08000000) ? 18 : 17;
            }
            return 15; // COLOR_BTNFACE
        });
    };
    if (horizontal) bar(h, false);
    if (vertical) bar(v, true);
    if (horizontal && vertical)
        draw({v.x, h.y, v.x + v.thickness, h.y + h.thickness}, [](int, int) { return 15; });
    remove_object(u32(dc));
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
