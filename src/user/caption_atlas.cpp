#include <cairo/cairo.h>
#include <cstring>
#include <memory>
#include "kernel_client.hpp"
#include "vm.hpp"

namespace nt {
namespace {
struct PngStream {
    const u8* data;
    unsigned remaining;

    static cairo_status_t read(void* context, unsigned char* dst, unsigned size) {
        auto& s = *static_cast<PngStream*>(context);
        if (size > s.remaining) return CAIRO_STATUS_READ_ERROR;
        std::memcpy(dst, s.data, size);
        s.data += size;
        s.remaining -= size;
        return CAIRO_STATUS_SUCCESS;
    }
};
} // namespace

// Only the publisher decodes the theme PNG. Neither guest pointers nor the
// full DWM atlas need to cross into the server or a consumer process.
bool publish_caption_atlas(const CaptionAtlas& atlas) {
    if (atlas.bytes < 24 || atlas.bytes > 4*1024*1024 ||
        !AddressSpace::get().readable(reinterpret_cast<u64>(atlas.png), atlas.bytes)) return false;
    auto png = static_cast<const u8*>(atlas.png);
    // Bound the decoded allocation using the PNG IHDR dimensions.
    auto dimension = [](const u8* p) {
        return !p[0] && !p[1] && (p[2]*256 + p[3]) <= 2048;
    };
    if (std::memcmp(png+12, "IHDR", 4) || !dimension(png+16) || !dimension(png+20)) return false;
    PngStream stream{png, atlas.bytes};
    std::unique_ptr<cairo_surface_t, decltype(&cairo_surface_destroy)> image(
        cairo_image_surface_create_from_png_stream(PngStream::read, &stream), cairo_surface_destroy);
    if (cairo_surface_status(image.get()) || cairo_image_surface_get_format(image.get()) != CAIRO_FORMAT_ARGB32)
        return false;
    int width = cairo_image_surface_get_width(image.get()), height = cairo_image_surface_get_height(image.get());
    int stride = cairo_image_surface_get_stride(image.get());
    auto pixels = cairo_image_surface_get_data(image.get());
    for (unsigned bank = 0; bank < 8; ++bank) {
        CaptionGlyphs strips{};
        for (unsigned i = 0; i < 4; ++i) {
            auto r = atlas.rect[bank / 4][bank % 4][i];
            if (r.left < 0 || r.top < 0 || r.right > width || r.bottom > height ||
                r.right <= r.left || r.bottom <= r.top || (r.bottom-r.top) % 4) return false;
            // Split states first, then remove each cell's one-pixel gutter.
            int w = r.right-r.left-2, h = (r.bottom-r.top)/4-2;
            if (w <= 0 || h <= 0 || w > 24 || h > 20) return false;
            auto& strip = strips.glyph[i];
            strip.width = w;
            strip.height = h;
            for (int state = 0; state < 4; ++state) {
                int top = r.top + state*(h+2) + 1;
                for (int y = 0; y < h; ++y)
                    std::memcpy(strip.pixels[state] + y*w, pixels + stride*(top+y) + (r.left+1)*4, w*4);
            }
        }
        if (!ok(client().publish_caption_glyphs(bank, strips))) return false;
    }
    return true;
}
} // namespace nt
