#pragma once
#include "display_x11_dpi.hpp"
#include <vector>
#include <unistd.h>
#ifdef HAVE_XCB_RENDER
#include <xcb/render.h>
#endif

namespace nt {
// One immutable guest image per window. Keep the source while selected so
// a RandR change can regenerate the device cursor without another SetCursor.
struct XBitmapCursor {
    xcb_connection_t* conn{};
    xcb_cursor_t id{};
    u64 serial{};
    int width{}, height{}, x{}, y{}, scaled_width{}, scaled_height{};
    std::vector<u32> source;

    void clear() {
        if (id) xcb_free_cursor(conn, id);
        id = 0;
        serial = 0;
        source = {};
    }
    ~XBitmapCursor() { clear(); }

    bool load(xcb_connection_t* c, const DisplayPacket& p, int fd) {
        if (serial == p.wp) return true;
        size_t count = size_t(p.width) * p.height;
        std::vector<u32> pixels(count);
        if (pread(fd, pixels.data(), count * 4, 0) != ssize_t(count * 4)) return false;
        clear();
        source = std::move(pixels);
        conn = c;
        serial = p.wp;
        width = p.width;
        height = p.height;
        x = p.x;
        y = p.y;
        return true;
    }

    static bool success(xcb_connection_t* c, xcb_void_cookie_t request) {
        auto error = xcb_request_check(c, request);
        if (!error) return true;
        free(error);
        return false;
    }

    xcb_pixmap_t upload(xcb_window_t root, int depth, int stride, const u8* bytes) const {
        int limit = xcb_get_setup(conn)->maximum_request_length * 4 - sizeof(xcb_put_image_request_t);
        if (stride > limit) return 0;
        auto pixmap = xcb_generate_id(conn);
        if (!success(conn, xcb_create_pixmap_checked(conn, depth, pixmap, root, scaled_width, scaled_height))) return 0;
        auto gc = xcb_generate_id(conn);
        xcb_create_gc(conn, gc, pixmap, 0, nullptr);
        for (int top = 0; top < scaled_height;) {
            int rows = std::min(limit / stride, scaled_height - top);
            if (!success(conn, xcb_put_image_checked(conn, XCB_IMAGE_FORMAT_Z_PIXMAP, pixmap, gc,
                    scaled_width, rows, 0, top, 0, depth, rows * stride, bytes + top * stride))) {
                xcb_free_pixmap(conn, pixmap);
                pixmap = 0;
                break;
            }
            top += rows;
        }
        xcb_free_gc(conn, gc);
        return pixmap;
    }

    void scale(xcb_window_t root, const XDpi& dpi, [[maybe_unused]] u32 format) {
        if (!serial) return;
        int w = std::max(1, dpi.host(width)), h = std::max(1, dpi.host(height));
        if (id && scaled_width == w && scaled_height == h) return;
        if (id) xcb_free_cursor(conn, id);
        id = 0;
        scaled_width = w;
        scaled_height = h;
        int hx = std::min(w - 1, dpi.host(x)), hy = std::min(h - 1, dpi.host(y));
        std::vector<u32> scaled;
        const u32* pixels = source.data();
        if (w != width || h != height) {
            scaled.resize(size_t(w) * h);
            for (int j = 0; j < h; ++j)
                for (int i = 0; i < w; ++i)
                    scaled[j * w + i] = source[(j * height / h) * width + i * width / w];
            pixels = scaled.data();
        }
        auto cursor = xcb_generate_id(conn);
#ifdef HAVE_XCB_RENDER
        if (format) {
            auto pixmap = upload(root, 32, w * 4, reinterpret_cast<const u8*>(pixels));
            if (pixmap) {
                auto picture = xcb_generate_id(conn);
                if (success(conn, xcb_render_create_picture_checked(conn, picture, pixmap, format, 0, nullptr))) {
                    if (success(conn, xcb_render_create_cursor_checked(conn, cursor, picture, hx, hy))) id = cursor;
                    xcb_render_free_picture(conn, picture);
                }
                xcb_free_pixmap(conn, pixmap);
                if (id) return;
            }
        }
#endif
        // Core cursors have two colours and a binary mask. Threshold the
        // premultiplied luminance relative to the pixel's alpha.
        auto setup = xcb_get_setup(conn);
        int pad = setup->bitmap_format_scanline_pad;
        int stride = ((w + pad - 1) / pad) * (pad / 8);
        std::vector<u8> black(stride * h), visible(stride * h);
        for (int j = 0; j < h; ++j) for (int i = 0; i < w; ++i) {
            u32 p = pixels[j * w + i], a = p >> 24;
            if (a < 128) continue;
            int k = j * stride + i / 8;
            u8 bit = setup->bitmap_format_bit_order == XCB_IMAGE_ORDER_LSB_FIRST ? 1 << (i % 8) : 128 >> (i % 8);
            visible[k] |= bit;
            if (3 * ((p >> 16) & 255) + 6 * ((p >> 8) & 255) + (p & 255) < 5 * a) black[k] |= bit;
        }
        auto src = upload(root, 1, stride, black.data());
        auto mask = upload(root, 1, stride, visible.data());
        if (src && mask && success(conn, xcb_create_cursor_checked(conn, cursor, src, mask,
                0, 0, 0, 65535, 65535, 65535, hx, hy))) id = cursor;
        if (src) xcb_free_pixmap(conn, src);
        if (mask) xcb_free_pixmap(conn, mask);
    }
};
} // namespace nt
