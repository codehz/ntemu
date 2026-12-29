#include <algorithm>
#include <cstring>
#include "gdi_objects.hpp"
#include "gdi_raster.hpp"
#include "log.hpp"
#include "raster_clip.hpp"
#include "raster_effects.hpp"
#include "stretch.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "csr.hpp"
#include "user_table.hpp"

namespace nt {
namespace {
using namespace gdi_detail;

// GdiDrawStream uses DWORD handles even in a 64-bit process.
constexpr u32 tile = 2, alpha = 4, keyed = 8, mirror = 16, direct = 32;
struct Grid {
    u32 opcode;
    i32 x0, y0, x1, y1;
    i32 sx, sy, right, bottom;
    u32 flags;
    i32 l, r, t, b;
    u32 key;

    bool valid(const GraphicObject& src) const {
        if ((flags & ~0x7fu) || (flags & (alpha|keyed)) == (alpha|keyed) ||
            sx < 0 || sy < 0 || right > src.width || bottom > src.height ||
            right <= sx || bottom <= sy) return false;
        return (flags & direct) || (l >= 0 && r >= 0 && t >= 0 && b >= 0 &&
               i64(l)+r <= right-sx && i64(t)+b <= bottom-sy);
    }
};
static_assert(sizeof(Grid) == 60);

struct GridAxis {
    i64 dst, src, first, last, left, right;
    bool repeat, vertical;

    GridAxis(i64 d, i64 s, i64 a, i64 b, u32 flags, bool y)
        : dst(d), src(s), first(a), last(b), left(a), right(b), repeat(flags & tile), vertical(y) {
        // EngNineGrid removes the middle if either rectangle has no room
        // for it. Split the entire destination proportionally, rounding down.
        if (d <= a+b || s == a+b) {
            left = d*a/(a+b);
            right = d-left;
        }
    }

    void scale_margins(i64 numerator, i64 denominator) {
        i64 a = (first * numerator + denominator/2) / denominator;
        i64 b = (last * numerator + denominator/2) / denominator;
        if (a + b < dst && first + last < src) {
            left = a;
            right = b;
        }
    }

    i64 sample(i64 p) const {
        i64 end = dst-right;
        if (p < left) return scale(p,left,first);
        if (p >= end) return src-last + scale(p-end,right,last);
        i64 size = src-first-last;
        return first + (repeat ? (p-left)%size : scale(p-left,end-left,size));
    }

    i64 scale(i64 p, i64 d, i64 s) const {
        if (d == s) return p;
        // The engine advances stretched scanlines from the bottom, so
        // vertical ties choose the upper pixel, horizontal ties the right.
        return vertical ? s-1-sample_axis(d-1-p,0,d,0,s) : sample_axis(p,0,d,0,s);
    }
};

// Prefer the nearest native plateau, breaking ties in favor of downsampling.
// A 19px caption glyph is a better source for 150% (20px) than 23px.
const GraphicObject* select_strip(const GraphicObject& src, unsigned slot, Grid& g, i64 width) {
    auto view = user_view();
    int frame = g.bottom - g.sy;
    if (src.height % frame || g.sy % frame) return &src;
    int count = src.height / frame, state = g.sy / frame;
    unsigned base = slot - slot % UserShared::plateaus;
    bool square = base < UserShared::square_end;
    {
        // A window can cross outputs after launch. Score metadata first:
        // only import the winning section on demand, not every intermediate
        // plateau. A revoked candidate falls back to the next closest one.
        auto image = &src;
        unsigned tried = 1u << (slot - base);
        for (;;) {
            auto score = [&](i64 size) {
                // Downsample the smallest covering check/radio strip.
                if (square && size < width) return i64(INT32_MAX) + width - size;
                return std::abs(width - size);
            };
            i64 best = score(src.width);
            unsigned pick = 0;
            u32 sibling = 0;
            for (unsigned i = 0; i < UserShared::plateaus; ++i) {
                if (tried & (1u << i)) continue;
                u32 h = __atomic_load_n(&view->theme_images[base+i], __ATOMIC_ACQUIRE);
                auto size = view->theme_widths[base+i];
                if (!h || !size) continue;
                auto distance = score(size);
                if (distance > best) continue;
                best = distance;
                pick = i;
                sibling = h;
            }
            if (!sibling) break;
            tried |= 1u << pick;
            auto candidate = lookup_bitmap(sibling);
            if (!candidate || !candidate->dib || !candidate->dib->session || candidate->height % count ||
                (square && candidate->height / count != candidate->width)) continue;
            image = candidate;
            break;
        }
        frame = image->height / count;
        g.right = image->width;
        g.sy = state * frame;
        g.bottom = g.sy + frame;
        LOG_TRACE("[theme] glyph slot=%u state=%d source=%dx%d", slot, state+1, image->width, frame);
        return image;
    }
}

unsigned image_slot(u32 handle) {
    auto view = user_view();
    if (view && handle) {
        for (unsigned slot = 0; slot < UserShared::image_count; ++slot)
            if (__atomic_load_n(&view->theme_images[slot], __ATOMIC_ACQUIRE) == handle) return slot;
    }
    return UserShared::image_count;
}

// LoadTheme retains the highest MINDPI not exceeding each real display's
// DPI. The publisher additionally caches every plateau for future outputs;
// those extra strips must not participate in IST_SIZE selection yet.
bool visible_plateau(const UserShared& view, unsigned dpi, unsigned next) {
    if (!dpi) return true;
    auto count = std::min(__atomic_load_n(&view.display.count, __ATOMIC_ACQUIRE), UserShared::monitor_limit);
    for (unsigned i = 0; i < count; ++i) {
        auto physical = view.monitors[i].dpi;
        if (dpi <= physical && physical < next) return true;
    }
    return false;
}

const GraphicObject* arrow_strip(const GraphicObject& source, unsigned slot, Box cell, Grid& g) {
    const auto& view = *user_view();
    auto frame = g.bottom - g.sy;
    unsigned states = source.height / frame;
    const auto& original = view.arrow_rules[slot - UserShared::arrow_start];
    // UxTheme has already done the size comparison. Never replace a
    // non-gated image or promote a smaller glyph to fill the button.
    if (original.states != states || !original.min_dpi) return &source;
    unsigned base = slot - slot % UserShared::plateaus;
    unsigned next = UINT32_MAX;
    for (unsigned i = base + UserShared::plateaus; i-- > base;) {
        auto handle = __atomic_load_n(&view.theme_images[i], __ATOMIC_ACQUIRE);
        const auto& rule = view.arrow_rules[i - UserShared::arrow_start];
        if (!handle || rule.states != states) continue;
        unsigned upper = next;
        if (rule.min_dpi) next = rule.min_dpi;
        if (i > slot || rule.min_width > cell.r-cell.l || rule.min_height > cell.b-cell.t ||
            !visible_plateau(view, rule.min_dpi, upper)) continue;
        if (i == slot) return &source;
        auto image = lookup_bitmap(handle);
        if (!image || !image->dib || !image->dib->session || image->height % states) continue;
        int height = image->height / states;
        if (image->width > cell.r-cell.l || height > cell.b-cell.t) continue;
        g.right = image->width;
        g.sy = (g.sy / frame) * height;
        g.bottom = g.sy + height;
        LOG_TRACE("[theme] arrow slot=%u -> %u state=%d source=%dx%d", slot, i,
                  g.sy / height + 1, image->width, height);
        return image;
    }
    return &source;
}

// Sample premultiplied channels at pixel centers, clamping to this frame
// rather than blending the adjacent state in a vertical theme strip.
u32 glyph_sample(const u32* pixels, i64 stride, i64 x, i64 y, const GridAxis& ax, const GridAxis& ay) {
    auto coordinate = [](i64 p, const GridAxis& a) {
        return std::clamp<i64>(((2*p+1)*a.src*128)/a.dst-128, 0, (a.src-1)*256);
    };
    auto mix = [](u32 a, u32 b, u32 f) {
        constexpr u32 mask = 0x00ff00ff;
        auto pair = [=](u32 lo, u32 hi) {
            return (((lo & mask)*(256-f) + (hi & mask)*f + 0x00800080) >> 8) & mask;
        };
        return pair(a,b) | (pair(a>>8,b>>8) << 8);
    };
    auto u = coordinate(x,ax), v = coordinate(y,ay);
    auto row = [&](i64 n) {
        auto src = pixels + n*stride;
        return mix(src[u/256], src[std::min(u/256+1, ax.src-1)], u%256);
    };
    return mix(row(v/256), row(std::min(v/256+1, ay.src-1)), v%256);
}

void draw_grid(Raster& out, Box clip, const GraphicObject& source, Grid g, u32 handle = 0, bool glyph = false) {
    auto [l,t] = out.map(g.x0,g.y0);
    auto [r,b] = out.map(g.x1,g.y1);
    bool reversed = r < l;
    if (reversed) std::swap(l,r);
    if (l >= r || t >= b || r-l > INT32_MAX || b-t > INT32_MAX) return;
    auto image = &source;
    i64 w = g.right-g.sx, h = g.bottom-g.sy;
    // UxTheme draws a nine-grid background and a centered glyph in two
    // successive streams. Match the state strips, not particular atlas sizes.
    auto& dc = out.d;
    int states = std::exchange(dc.theme_states, 0);
    if (source.dib && source.dib->session &&
        source.width == w && source.height % h == 0 && source.height > h && g.sy % h == 0) {
        if (!(g.flags & direct) && (g.l || g.r || g.t || g.b)) {
            dc.theme_grid = {l,t,r,b};
            dc.theme_states = source.height / h;
        } else if (dc.dpi > 96 && !reversed && g.flags == (alpha | 1) && !g.l && !g.r && !g.t && !g.b) {
            unsigned slot = image_slot(handle);
            if (slot >= UserShared::menu_start && slot < UserShared::thumb_start) {
                // Depending on system DPI, UxTheme either centers the native
                // arrow or emits the whole menu cell. Keep its aspect ratio
                // and use the target DC's scale in both cases.
                unsigned base = slot - slot % UserShared::plateaus;
                auto width = user_view()->theme_widths[base];
                if (width) {
                    i64 gw = std::min(r-l, (i64(width)*dc.dpi + 48)/96);
                    i64 gh = std::min(b-t, (i64(width-1)*dc.dpi + 48)/96);
                    l += (r-l-gw)/2;
                    t += (b-t-gh)/2;
                    r = l+gw;
                    b = t+gh;
                    image = select_strip(source, slot, g, gw);
                    glyph = true;
                }
            }
        } else if (states == source.height / h && (g.flags & ~mirror) == (direct | alpha) &&
                   r-l == w && b-t == h) {
            unsigned slot = image_slot(handle);
            bool glyph_clip = clip.l == l && clip.t == t && clip.r == r && clip.b == b;
            auto cell = dc.theme_grid;
            auto width = cell.r-cell.l, height = cell.b-cell.t;
            auto native = slot >= UserShared::caption_start && slot < UserShared::menu_start
                          ? user_view()->theme_widths[slot - slot % UserShared::plateaus] : 0;
            i64 gw = (i64(native)*dc.dpi + 48)/96, gh = gw;
            // UxTheme can round either way when the cell and the glyph
            // differ in parity. Compare doubled centers, not truncated offsets.
            bool centered = std::abs(l + r - cell.l - cell.r) <= 1;
            bool middle = std::abs(t + b - cell.t - cell.b) <= 1;
            if (UserShared::arrow_slot(slot) && middle && centered) {
                image = arrow_strip(source, slot, cell, g);
                if (image != &source) {
                    // Preserve the original direct alpha operation and application clip.
                    l = cell.l + (width - image->width) / 2;
                    t = cell.t + (height - (g.bottom-g.sy)) / 2;
                    r = l + image->width;
                    b = t + (g.bottom-g.sy);
                }
            } else if (native && dc.dpi > 96 && !reversed && !(g.flags & mirror) && middle && centered &&
                       clip.l <= l && clip.t <= t && clip.r >= r && clip.b >= b && gw <= width && gh <= height + 1) {
                gh = std::min(gh, height);
                l = cell.l + (width-gw)/2;
                t = cell.t + (height-gh)/2;
                r = l + gw;
                b = t + gh;
                // Only expand the caption's own glyph clip, never an application clip.
                if (glyph_clip) clip = dc.clip.intersect({l,t,r,b});
                g.flags &= ~direct;
                g.l = g.r = g.t = g.b = 0;
                image = select_strip(source, slot, g, gw);
                glyph = true;
            }
        }
    }
    // COMCTL32 also draws into compatible memory DCs. Match the native
    // strip to the track thickness, independent of the page length.
    bool thumb = false, vert = false;
    if (source.dib && source.dib->session && !(g.flags & direct) &&
        g.l && g.r && g.t && g.b && w == source.width && h * 5 == source.height && g.sy % h == 0) {
        unsigned slot = image_slot(handle);
        LOG_TRACE("[theme] grid slot=%u dpi=%u source=%dx%d", slot, dc.dpi, source.width, source.height);
        if (slot >= UserShared::thumb_start && slot < UserShared::grid_start) {
            thumb = true;
            vert = ((slot - UserShared::thumb_start) / UserShared::plateaus) % 2 != 0;
            i64 width = vert ? r-l : ((b-t)*w + h/2)/h;
            image = select_strip(source, slot, g, width);
            // Stretch only along the scroll axis. Sample the complete
            // cross section instead of expanding its center texel.
            auto scale = [](int& a, int& b, i64 from, i64 to) {
                a = (a*to + from/2)/from;
                b = std::min<i64>((b*to + from/2)/from, to-a);
            };
            if (vert) {
                g.l = g.r = 0;
                scale(g.t, g.b, h, image->height / 5);
            } else {
                g.t = g.b = 0;
                scale(g.l, g.r, w, image->width);
            }
        }
    }
    const auto& src = *image;
    w = g.right-g.sx;
    h = g.bottom-g.sy;
    if (g.flags & direct) {
        if (reversed) {
            l = std::max(l,r-w);
            t = std::max(t,b-h);
        } else {
            r = std::min(r,l+w);
            b = std::min(b,t+h);
        }
        g.l = g.r = g.t = g.b = 0;
    }
    Box area = clip.intersect({l,t,r,b});
    if (area.empty()) return;
    GridAxis horizontal(r-l,w,g.l,g.r,g.flags,false);
    GridAxis vertical(b-t,h,g.t,g.b,g.flags,true);
    if (thumb) {
        auto& cross = vert ? horizontal : vertical;
        auto& axis = vert ? vertical : horizontal;
        axis.scale_margins(cross.dst, cross.src);
    } else if (dc.dpi > 96 && source.dib && source.dib->session && g.l && g.r && g.t && g.b) {
        // Only publisher-identified popup borders and bar items have fixed
        // logical edges. Other streams may already carry scaled margins.
        auto view = user_view();
        for (unsigned i = UserShared::grid_start; view && handle && i < UserShared::image_count; ++i) {
            if (__atomic_load_n(&view->theme_images[i], __ATOMIC_ACQUIRE) != handle) continue;
            horizontal.scale_margins(dc.dpi, 96);
            vertical.scale_margins(dc.dpi, 96);
            break;
        }
    }
    const u32* pixels = src.dib ? src.dib->pixels : src.bits.data();
    i64 stride = src.dib ? src.dib->stride : src.width;
    pixels += g.sy*stride + g.sx;
    // Distinct DIB handles can map the same section.
    std::vector<u32> saved;
    auto target = out.d.target ? nullptr : lookup_bitmap(out.d.image);
    if (src.dib && target && target->dib && src.dib->backing == target->dib->backing) {
        saved.resize(w*h);
        for (i64 y = 0; y < h; ++y) std::copy_n(pixels+y*stride,w,saved.data()+y*w);
        pixels = saved.data();
        stride = w;
    }
    ScanClip region{out.d.mapping.clip ? &*out.d.mapping.clip : nullptr};
    u32 key = swap_rb(g.key);
    bool filter = glyph && !(g.flags & direct) && ((r-l)%w || (b-t)%h);
    for (i64 y = area.t; y < area.b; ++y) {
        auto row = pixels + stride*((g.flags & direct) ? y-t : vertical.sample(y-t));
        region.row(y,area.l,area.r,false,[&](i64 start, i64 stop) {
            for (i64 x = start; x < stop; ++x) {
                i64 dx = reversed && (g.flags & mirror) ? r-1-x : x-l;
                u32 pixel = filter ? glyph_sample(pixels, stride, dx, y-t, horizontal, vertical)
                                   : row[(g.flags & direct) ? dx : horizontal.sample(dx)];
                if ((g.flags & keyed) && transparent_key(pixel,key)) continue;
                auto& dest = *out.at(x,y);
                dest = (g.flags & alpha) ? source_over(pixel,dest,0x01ff0000) : pixel;
            }
        });
    }
    out.damage(area);
}

// Tint only the chromatic coverage of the original premultiplied Aero
// glyph. Preserve its alpha, neutral borders, check mark and shading.
u32 accent_pixel(u32 pixel, u32 rgb) {
    int a = pixel >> 24, r = pixel >> 16 & 255, g = pixel >> 8 & 255, b = pixel & 255;
    if (b <= r || g < r || b > a) return pixel;
    int coverage = b-r;
    auto channel = [&](int c) { return r + (coverage*(c & 255) + 127)/255; };
    return (pixel & 0xff000000) | (channel(rgb) << 16) | (channel(rgb >> 8) << 8) | channel(rgb >> 16);
}

void draw_part(Raster& out, Box clip, const GraphicObject& src, u32 handle, Grid g) {
    int side = src.width;
    if (!src.dib || !src.dib->session || (g.flags != (alpha | 1) && g.flags != (alpha | direct)) ||
        g.sx || g.right != side ||
        g.bottom-g.sy != side || g.sy % side || g.l || g.r || g.t || g.b)
        return draw_grid(out, clip, src, g, handle);
    auto view = user_view();
    if (!view) return draw_grid(out, clip, src, g);
    unsigned slot = image_slot(handle);
    if (slot >= UserShared::square_end) return draw_grid(out, clip, src, g, handle);

    int state = g.sy / side;
    auto image = &src;
    if (!(g.flags & direct)) {
        i64 width = i64(g.x1)-g.x0, height = i64(g.y1)-g.y0;
        i64 size = std::min(width, height);
        if (slot >= UserShared::button_end) {
            // MENU_POPUPCHECK can cover the entire gutter cell instead of
            // just the centered glyph. An offscreen DC may instead receive
            // an already sized frame from OpenThemeDataForDpi.
            unsigned base = slot - slot % UserShared::plateaus;
            auto native = view->theme_widths[base];
            if (native && (out.d.target || out.d.dpi > 96))
                size = std::min(size, (i64(native)*out.d.dpi + 48)/96);
            if (size <= 0) return;
            g.x0 += (width-size)/2;
            g.y0 += (height-size)/2;
            g.x1 = g.x0 + size;
            g.y1 = g.y0 + size;
        }
        image = select_strip(src, slot, g, size);
        side = image->width;
    }
    if (slot >= UserShared::button_end) return draw_grid(out, clip, *image, g, 0, true);
    u32 accent = view->theme_accent;
    LOG_TRACE("[theme] button slot=%u state=%d side=%d accent=%x", slot, state+1, side, accent);
    if (accent == UINT32_MAX || state < 4 || state % 4 == 3 || side > 128)
        return draw_grid(out, clip, *image, g, 0, true);

    // Never mutate the publisher's mapped section. Reuse one scratch tile
    // under the same GDI lock as the rest of the draw stream.
    static GraphicObject tile_image;
    tile_image.width = tile_image.height = side;
    tile_image.bits.resize(side * side);
    for (int y = 0; y < side; ++y) {
        auto row = image->dib->pixels + (g.sy+y)*image->dib->stride;
        for (int x = 0; x < side; ++x) tile_image.bits[y*side+x] = accent_pixel(row[x], accent);
    }
    g.sy = 0;
    g.bottom = side;
    draw_grid(out, clip, tile_image, g, 0, true);
}

Grid read_grid(const u8* data) {
    Grid g;
    std::memcpy(&g,data,sizeof(g));
    return g;
}
}  // namespace

// Raster operations complete synchronously under the shared GDI lock.
NTSYS(NtGdiFlush) {
    auto guard = gdi_detail::lock_gdi();
    return 1;
}

NTSYS(NtGdiDrawStream) {
    using namespace gdi_detail;
    u32 size = c.arg32(1);
    if (size < 4 || size > 0x2710000 || !AddressSpace::get().readable(c.arg(2),size)) return 0;
    u8 small[256];
    std::unique_ptr<u8[]> large;
    if (size > sizeof(small)) large = std::make_unique_for_overwrite<u8[]>(size);
    u8* data = large ? large.get() : small;
    std::memcpy(data,gp<const u8>(c.arg(2)),size);
    auto word = [&](u32 pos) {
        u32 value;
        std::memcpy(&value,data+pos,4);
        return value;
    };
    if (word(0) != 0x44727753) return 0;
    auto guard = lock_gdi();
    DC* dc = nullptr;
    GraphicObject* src = nullptr;
    u32 source_handle = 0;
    Box clip{};
    // win32kfull queues consecutive op9 records until a binding changes
    // or exact end of stream. A malformed run is never partially drawn.
    u32 pending = 0;
    bool blend = false;
    for (u32 pos = 4;;) {
        if (pos != size && size-pos < 4) return 1;
        u32 op = pos == size ? 0 : word(pos);
        if (pending && (op == 0 || op == 1)) {
            auto target = dc->target ? nullptr : lookup_bitmap(dc->image);
            if ((!dc->target && !target) || (blend && target && target->monochrome) || clip.empty()) return 0;
            Raster out(*dc);
            Box bounds = clip.intersect(dc->clip);
            if (!bounds.empty()) {
                for (u32 i = pending; i < pos; i += sizeof(Grid))
                    draw_part(out,bounds,*src,source_handle,read_grid(data+i));
            }
            pending = 0;
            blend = false;
        }
        if (pos == size) return 1;
        if (op == 0) {
            if (size-pos < 24 || u64(i64(i32(word(pos+4)))) != c.arg(0)) return 0;
            dc = lookup_dc(c.arg(0));
            if (!dc) return 0;
            auto m = device_matrix(*dc);
            if (m.xy || m.yx) return 0;
            clip = mapped_box(m,{i32(word(pos+8)),i32(word(pos+12)),
                                 i32(word(pos+16)),i32(word(pos+20))});
            pos += 24;
        } else if (op == 1) {
            if (!dc || size-pos < 8) return 0;
            source_handle = word(pos+4);
            src = lookup_bitmap(source_handle);
            if (!src || src->monochrome || (!dc->target && src == lookup_bitmap(dc->image))) return 0;
            pos += 8;
        } else if (op == 9) {
            if (!src || size-pos < sizeof(Grid)) return 0;
            Grid g = read_grid(data+pos);
            if (!g.valid(*src)) return 0;
            LOG_TRACE("[drawstream] src=%dx%d rect=%d,%d,%d,%d dst=%d,%d,%d,%d flags=%x margins=%d,%d,%d,%d key=%x",
                      src->width,src->height,g.sx,g.sy,g.right,g.bottom,g.x0,g.y0,g.x1,g.y1,
                      g.flags,g.l,g.r,g.t,g.b,g.key);
            if (!pending) pending = pos;
            if (g.flags & alpha) blend = true;
            pos += sizeof(Grid);
        } else return 0;
    }
}
}  // namespace nt
