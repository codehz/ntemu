#pragma once

#include "gdi_internal.hpp"

namespace nt {
namespace gdi_detail {
cairo_matrix_t device_matrix(const DC& d);
std::pair<i64,i64> mapped(const cairo_matrix_t& m, double x, double y);
Box mapped_box(const cairo_matrix_t& m, Box b);
bool dc_visible(const DC& d, i64 x, i64 y);
Box blit_box(Call& c);
bool pattern(DC& d, Box b, u32 rop, u64 h);

// COLORREF and XRGB8888 have opposite red/blue channel order.
inline u32 swap_rb(u32 rgb) { return __builtin_bswap32(rgb) >> 8; }
struct Raster {
    DC& d;
    cairo_matrix_t transform = device_matrix(d);
    std::pair<i64,i64> map(i64 x, i64 y) const { return mapped(transform,x,y); }
    bool visible(i64 x, i64 y) const { return dc_visible(d,x,y); }
    u32* bits;
    int width, height, stride;
    explicit Raster(DC& dc) : d(dc) {
        if (d.target) {
            bits = d.target->pixels;
            stride = width = d.target->width;
            height = d.target->height;
        } else {
            auto o = find(d.image, bitmap);
            bits = o->dib ? o->dib->pixels : o->bits.data();
            stride = o->dib ? o->dib->stride : o->width;
            width = o->width;
            height = o->height;
        }
    }
    u32* at(i64 x, i64 y) const { return bits + (y+d.y)*stride + x+d.x; }
    void damage(Box b) const {
        b = b.intersect(d.clip);
        if (d.target && !d.paint && !b.empty()) present(*d.target, b.l+d.x, b.t+d.y, b.r-b.l, b.b-b.t);
    }
};

struct Canvas : Raster {
    cairo_t* cr;
    explicit Canvas(DC& dc) : Raster(dc) {
        auto image = cairo_image_surface_create_for_data(reinterpret_cast<u8*>(bits), CAIRO_FORMAT_RGB24,
                                                         width,height,stride*4);
        cr = cairo_create(image);
        cairo_surface_destroy(image);
        cairo_translate(cr,d.x,d.y);
        auto b = d.clip;
        cairo_rectangle(cr,b.l,b.t,b.r-b.l,b.b-b.t);
        cairo_clip(cr);
        if (d.mapping.clip) {
            for (auto r : *d.mapping.clip) cairo_rectangle(cr,r.left,r.top,r.right-r.left,r.bottom-r.top);
            cairo_clip(cr);
        }
        cairo_set_antialias(cr,CAIRO_ANTIALIAS_NONE);
    }
    ~Canvas() { cairo_destroy(cr); }
    void source(u32 rgb) {
        cairo_set_source_rgb(cr,(rgb & 255)/255.,(rgb >> 8 & 255)/255.,(rgb >> 16 & 255)/255.);
    }
    bool finish(Box b) {
        cairo_surface_flush(cairo_get_target(cr));
        if (cairo_status(cr) != CAIRO_STATUS_SUCCESS) return false;
        damage(b);
        return true;
    }
};
}  // namespace gdi_detail
}  // namespace nt
