#pragma once

#include "display.hpp"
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
    u64 generation{};
    dev_t device{};
    ino_t inode{};
    const u32* source{};
    u32* image{};
    std::vector<u32> tile;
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
        detach();
        if (gc) xcb_free_gc(connection, gc);
        gc = 0;
        size_t bytes = size_t(width) * height * sizeof(u32);
        if (source) munmap(const_cast<u32*>(source), bytes);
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

    void put(int x, int y, int w, int h) {
        if (segment) {
            // The checked round trip fences server reads before we reuse the staging image.
            auto cookie = xcb_shm_put_image_checked(connection, drawable, gc, width, height,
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
                xcb_put_image(connection, XCB_IMAGE_FORMAT_Z_PIXMAP, drawable, gc, columns, rows,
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
    ~XSurface() { clear(); }

    void color_key(const DisplayPacket& p) {
        u32 color = p.color_key;
        u32 next = (p.layer_flags & 1) ? ((color & 255) << 16) | (color & 0xff00) | ((color >> 16) & 255) : ~0u;
        if (key == next) return;
        key = next;
        if (depth == 32 && image) {
            for (int i = 0; i < width * height; ++i) image[i] = pixel(source[i]);
            put(0, 0, width, height);
        }
    }

    void update(xcb_connection_t* c, xcb_drawable_t target, u8 bits, const DisplayPacket& p, int fd) {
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
        bool resize = changed || !image || width != p.width || height != p.height;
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
                width = p.width;
                height = p.height;
                attach(bytes);
                if (!image) {
                    auto storage = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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
            w = width;
            h = height;
        }

        // Snapshot only committed damage. Expose must not reveal later guest writes.
        for (int row = y; row < y + int(h); ++row) {
            int offset = row * width + x;
            if (depth == 24) memcpy(image + offset, source + offset, w * sizeof(u32));
            else for (int i = offset; i < offset + int(w); ++i) image[i] = pixel(source[i]);
        }
        put(x, y, w, h);
    }

    void expose(int x, int y, int w, int h) {
        if (!image || w <= 0 || h <= 0) return;
        u64 columns = w, rows = h;
        if (clip(x, columns, width) && clip(y, rows, height)) put(x, y, columns, rows);
    }
};

}  // namespace nt
