#pragma once
#include "display_x11_dpi.hpp"

#include "display.hpp"
#ifdef HAVE_XCB_PRESENT
#include <xcb/present.h>
#endif
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <xcb/xcb.h>
#include <xcb/shm.h>

namespace nt {

class XSurface {
    xcb_connection_t* connection{};
    xcb_drawable_t drawable{};
    xcb_gcontext_t gc{};
    xcb_shm_seg_t segment{};
    u8 depth{};
    int width{}, height{};
    int source_width{}, source_height{};
    XDpi scale;
    u64 generation{};
    dev_t device{};
    ino_t inode{};
    const u32* source{};
    u32* image{};
    std::vector<u32> tile;
#ifdef HAVE_XCB_PRESENT
    xcb_present_event_t subscription{};
    xcb_pixmap_t pixmap{};
    u32 serial{};
    bool in_flight = false;
    int left{}, top{}, right{}, bottom{};
#endif
    u32 key = ~0u;
    u32 pixel(u32 raw) const { return (raw & 0xffffff) == key ? 0 : raw | 0xff000000u; }

    static bool success(xcb_connection_t* c, xcb_void_cookie_t cookie) {
        auto error = xcb_request_check(c, cookie);
        if (!error) return !xcb_connection_has_error(c);
        free(error);
        return false;
    }

    void detach() {
        if (segment) xcb_shm_detach(connection, segment);
        segment = 0;
    }

    void clear() {
#ifdef HAVE_XCB_PRESENT
        // Present retains the old pixmap until completion, even after FreePixmap.
        if (pixmap) xcb_free_pixmap(connection, pixmap);
        pixmap = 0;
        right = bottom = 0;
#endif
        detach();
        if (gc) xcb_free_gc(connection, gc);
        gc = 0;
        size_t bytes = size_t(width) * height * sizeof(u32);
        if (source) munmap(const_cast<u32*>(source), size_t(source_width) * source_height * sizeof(u32));
        if (image) munmap(image, bytes);
        source = image = nullptr;
    }

    void attach(size_t bytes) {
        auto ext = xcb_get_extension_data(connection, &xcb_shm_id);
        if (!ext || !ext->present) return;
        auto query = xcb_shm_query_version(connection);
        auto version = xcb_shm_query_version_reply(connection, query, nullptr);
        if (!version) return;
        bool supported = version->major_version > 1 ||
                         (version->major_version == 1 && version->minor_version >= 2);
        free(version);
        if (!supported) return;

        int fd = memfd_create("ntemu-x11", MFD_CLOEXEC);
        if (fd < 0) return;
        void* mapping = MAP_FAILED;
        if (!ftruncate(fd, bytes)) mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mapping == MAP_FAILED) {
            close(fd);
            return;
        }
        image = static_cast<u32*>(mapping);
        auto id = xcb_generate_id(connection);
        // XCB consumes this private fd even if the server rejects the attach.
        if (success(connection, xcb_shm_attach_fd_checked(connection, id, fd, 1))) segment = id;
    }

    void upload(xcb_drawable_t target, int x, int y, int w, int h) {
        if (segment) {
            // The checked round trip fences server reads before we reuse the staging image.
            auto cookie = xcb_shm_put_image_checked(connection, target, gc, width, height,
                x, y, w, h, x, y, depth, XCB_IMAGE_FORMAT_Z_PIXMAP, 0, segment, 0);
            if (success(connection, cookie)) return;
            detach();
        }

        // Core request lengths are in four-byte units, as is each XRGB pixel.
        int capacity = xcb_get_setup(connection)->maximum_request_length - int(sizeof(xcb_put_image_request_t) / 4);
        if (capacity <= 0) return;
        for (int left = x; left < x + w;) {
            int columns = std::min(capacity, x + w - left);
            for (int top = y; top < y + h;) {
                int rows = std::min(capacity / columns, y + h - top);
                auto pixels = image + top * width + left;
                if (columns != width && rows > 1) {
                    tile.resize(columns * rows);
                    for (int i = 0; i < rows; ++i)
                        memcpy(tile.data() + i * columns, pixels + i * width, columns * sizeof(u32));
                    pixels = tile.data();
                }
                xcb_put_image(connection, XCB_IMAGE_FORMAT_Z_PIXMAP, target, gc, columns, rows,
                              left, top, 0, depth, columns * rows * sizeof(u32), reinterpret_cast<const u8*>(pixels));
                top += rows;
            }
            left += columns;
        }
    }

    static bool clip(int& origin, u64& extent, int limit) {
        if (origin < 0) {
            u64 skip = -int64_t(origin);
            if (extent <= skip) return false;
            extent -= skip;
            origin = 0;
        }
        if (origin >= limit) return false;
        extent = std::min<u64>(extent, limit - origin);
        return extent != 0;
    }

public:
    XSurface() = default;
    XSurface(const XSurface&) = delete;
    XSurface& operator=(const XSurface&) = delete;
#ifdef HAVE_XCB_PRESENT
    void subscribe(xcb_connection_t* c, xcb_window_t window) {
        auto id = xcb_generate_id(c);
        if (success(c, xcb_present_select_input_checked(c, id, window, XCB_PRESENT_EVENT_MASK_COMPLETE_NOTIFY)))
            subscription = id;
    }

    bool complete(const xcb_present_complete_notify_event_t& event) {
        if (event.event != subscription || event.serial != serial || !in_flight ||
            event.kind != XCB_PRESENT_COMPLETE_KIND_PIXMAP) return false;
        in_flight = false;
        if (right) submit();
        return event.mode != XCB_PRESENT_COMPLETE_MODE_SKIP;
    }

    void submit() {
        // Only the staging image changes while the server owns the pixmap.
        // COPY makes completion a safe reuse point. Target MSC 0 without
        // ASYNC asks the server for the next available presentation cycle.
        if (!pixmap) {
            auto id = xcb_generate_id(connection);
            if (success(connection, xcb_create_pixmap_checked(connection, depth, id, drawable, width, height)))
                pixmap = id;
            left = top = 0;
            right = width;
            bottom = height;
        }
        if (pixmap) {
            upload(pixmap, left, top, right - left, bottom - top);
            auto cookie = xcb_present_pixmap_checked(connection, drawable, pixmap, ++serial, XCB_NONE, XCB_NONE,
                0, 0, XCB_NONE, XCB_NONE, XCB_NONE, XCB_PRESENT_OPTION_COPY, 0, 0, 0, 0, nullptr);
            in_flight = success(connection, cookie);
        }
        right = bottom = 0;
        if (!in_flight) {
            subscription = 0;
            upload(drawable, 0, 0, width, height);
        }
    }
#endif

    void put(int x, int y, int w, int h) {
#ifdef HAVE_XCB_PRESENT
        if (subscription) {
            left = right ? std::min(left, x) : x;
            top = bottom ? std::min(top, y) : y;
            right = std::max(right, x + w);
            bottom = std::max(bottom, y + h);
            if (!in_flight) submit();
            return;
        }
#endif
        upload(drawable, x, y, w, h);
    }

    ~XSurface() { clear(); }

    void color_key(const DisplayPacket& p) {
        u32 color = p.color_key;
        u32 next = (p.layer_flags & 1) ? ((color & 255) << 16) | (color & 0xff00) | ((color >> 16) & 255) : ~0u;
        if (key == next) return;
        key = next;
        if (depth == 32 && image) {
            snapshot(0, 0, width, height);
            put(0, 0, width, height);
        }
    }

    WindowRect caret{};
    u32 caret_mask{};
    void snapshot(int x, int y, int w, int h) {
        for (int row = y; row < y + h; ++row) {
            auto src = source + scale.sample(row) * source_width;
            auto dst = image + row * width;
            if (depth == 24 && scale.dpi == scale.render) memcpy(dst + x, src + x, w * sizeof(u32));
            else if (scale.dpi == 2 * scale.render && depth == 24 && !(x & 1) && !(w & 1)) {
                // Damage edges at 2x cover whole pairs. Copying the previous
                // row would also duplicate a caret drawn over that row.
                for (int i = x; i < x + w; i += 2) dst[i] = dst[i+1] = src[i/2];
            } else for (int i = x; i < x + w; ++i) dst[i] = pixel(src[scale.sample(i)]);
            if (caret_mask && row >= caret.top && row < caret.bottom)
                for (int i = std::max(x, caret.left); i < std::min(x + w, caret.right); ++i)
                    dst[i] ^= caret_mask;
        }
    }

    void update(xcb_connection_t* c, xcb_drawable_t target, u8 bits, const DisplayPacket& p, int fd, const XDpi& dpi) {
        if (!c || !target || (bits != 24 && bits != 32) || p.width <= 0 || p.height <= 0 ||
            p.width > 32768 || p.height > 32768 || u64(p.width) * p.height > (1ull << 26)) return;
        int x = p.x, y = p.y;
        u64 w = p.wp, h = p.lp;
        if (!clip(x, w, p.width) || !clip(y, h, p.height)) return;
        bool changed = connection != c || drawable != target || depth != bits;
        if (!changed && p.generation < generation) return;
        size_t bytes = size_t(p.width) * p.height * sizeof(u32);
        struct stat info{};
        if (fstat(fd, &info) || info.st_size < off_t(bytes)) return;
        auto columns = dpi.host(p.width), rows = dpi.host(p.height);
        if (columns > 32768 || rows > 32768 || u64(columns) * rows > (1ull << 26)) return;
        size_t staging = size_t(columns) * rows * sizeof(u32);
        bool resize = changed || !image || width != columns || height != rows ||
                      source_width != p.width || source_height != p.height ||
                      scale.dpi != dpi.dpi || scale.render != dpi.render;
        if (resize || generation != p.generation || device != info.st_dev || inode != info.st_ino) {
            auto mapping = mmap(nullptr, bytes, PROT_READ, MAP_SHARED, fd, 0);
            if (mapping == MAP_FAILED) return;
            if (resize) {
                auto id = xcb_generate_id(c);
                if (!success(c, xcb_create_gc_checked(c, id, target, 0, nullptr))) {
                    munmap(mapping, bytes);
                    return;
                }
                clear();
                connection = c;
                drawable = target;
                depth = bits;
                gc = id;
                scale = dpi;
                source_width = p.width;
                source_height = p.height;
                width = columns;
                height = rows;
                attach(staging);
                if (!image) {
                    auto storage = mmap(nullptr, staging, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                    if (storage == MAP_FAILED) {
                        munmap(mapping, bytes);
                        clear();
                        return;
                    }
                    image = static_cast<u32*>(storage);
                }
            } else munmap(const_cast<u32*>(source), bytes);
            source = static_cast<const u32*>(mapping);
            device = info.st_dev;
            inode = info.st_ino;
            generation = p.generation;
            x = y = 0;
            w = p.width;
            h = p.height;
        }

        auto edge = [&](int n) { return dpi.edge(n); };
        caret = {edge(p.caret.left), edge(p.caret.top), edge(p.caret.right), edge(p.caret.bottom)};
        caret_mask = p.caret_mask;
        int right = std::min(width, edge(x + int(w))), bottom = std::min(height, edge(y + int(h)));
        x = edge(x);
        y = edge(y);
        if (x >= right || y >= bottom) return;
        snapshot(x, y, right - x, bottom - y);
        put(x, y, right - x, bottom - y);
    }

    void expose(int x, int y, int w, int h) {
        if (!image || w <= 0 || h <= 0) return;
        u64 columns = w, rows = h;
        if (clip(x, columns, width) && clip(y, rows, height)) put(x, y, columns, rows);
    }
};

}  // namespace nt
