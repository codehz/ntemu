#pragma once
#include "display_x11_dpi.hpp"

#include "display.hpp"
#include "display_preview.hpp"
#ifdef HAVE_XCB_RENDER
#include <xcb/render.h>
#endif
#ifdef HAVE_XCB_SYNC
#include <xcb/sync.h>
#endif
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

struct XExtensions {
    u8 shm_event{};
    bool argb{};
    u32 cursor_format{};
#ifdef HAVE_XCB_RENDER
    xcb_render_pictformat_t format{};
#endif
#ifdef HAVE_XCB_SYNC
    bool sync{};
#endif
    void init(xcb_connection_t* c, [[maybe_unused]] xcb_visualid_t visual) {
        auto shm = xcb_get_extension_data(c, &xcb_shm_id);
        if (shm && shm->present) {
            auto v = xcb_shm_query_version_reply(c, xcb_shm_query_version(c), nullptr);
            if (v && (v->major_version > 1 || (v->major_version == 1 && v->minor_version >= 2)))
                shm_event = shm->first_event + XCB_SHM_COMPLETION;
            free(v);
        }
#ifdef HAVE_XCB_SYNC
        auto s = xcb_get_extension_data(c, &xcb_sync_id);
        if (s && s->present) {
            auto r = xcb_sync_initialize_reply(c, xcb_sync_initialize(c, 3, 1), nullptr);
            sync = r && r->major_version >= 3;
            free(r);
        }
#endif
#ifdef HAVE_XCB_RENDER
        auto render = xcb_get_extension_data(c, &xcb_render_id);
        if (!render || !render->present) return;
        auto v = xcb_render_query_version_reply(c, xcb_render_query_version(c, 0, 11), nullptr);
        bool transforms = v && (v->major_version || v->minor_version >= 6);
        free(v);
        if (!transforms) return;
        auto formats = xcb_render_query_pict_formats_reply(c, xcb_render_query_pict_formats(c), nullptr);
        if (!formats) return;
        for (auto screen = xcb_render_query_pict_formats_screens_iterator(formats); screen.rem; xcb_render_pictscreen_next(&screen))
            for (auto d = xcb_render_pictscreen_depths_iterator(screen.data); d.rem; xcb_render_pictdepth_next(&d))
                for (auto p = xcb_render_pictdepth_visuals_iterator(d.data); p.rem; xcb_render_pictvisual_next(&p))
                    if (p.data->visual == visual) format = p.data->format;
        // A 24-bit root visual can still have an ARGB32 cursor format.
        for (auto f = xcb_render_query_pict_formats_formats_iterator(formats); f.rem; xcb_render_pictforminfo_next(&f)) {
            if (f.data->type != XCB_RENDER_PICT_TYPE_DIRECT || f.data->depth != 32) continue;
            const auto& d = f.data->direct;
            if (d.alpha_shift == 24 && d.alpha_mask == 255 && d.red_shift == 16 && d.green_shift == 8 &&
                d.blue_shift == 0 && d.red_mask == 255 && d.green_mask == 255 && d.blue_mask == 255) {
                cursor_format = f.data->id;
                if (cursor_format == format) break;
            }
        }
        argb = argb && format && cursor_format == format;
        free(formats);
#endif
    }
};

class XSurface {
    xcb_connection_t* connection{};
    xcb_drawable_t drawable{};
    xcb_gcontext_t gc{};
    xcb_shm_seg_t segment{};
    bool use_shm{}, busy{};
    unsigned upload_sequence{};
    size_t capacity{};
    int actual_width{}, actual_height{};
    const DisplayPacket* state{};
    struct Buffer {
        xcb_pixmap_t id{};
        int width{}, height{};
#ifdef HAVE_XCB_RENDER
        xcb_render_picture_t picture{};
#endif
    } retained, preview;
    std::vector<u32> scaled;
#ifdef HAVE_XCB_RENDER
    xcb_render_pictformat_t format{};
#endif
#ifdef HAVE_XCB_SYNC
    xcb_sync_counter_t counter{};
    xcb_sync_int64_t requested{}, ready{};
    bool requested_sync{}, pending_sync{};
#endif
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
    Buffer submitted;
    u32 serial{}, present_sequence{};
    bool in_flight{}, dirty{}, repair{};
    WindowRect damage{};
#endif
    u32 key = ~0u;
    int alpha_side{};
    FrameMask frame;
    bool composited{};
    u32 frame_style{}, frame_exstyle{}, frame_color{};
    FrameMode frame_mode{};
    u32 pixel(u32 raw) const { return (raw & 0xffffff) == key ? 0 : raw | 0xff000000u; }

    static bool success(xcb_connection_t* c, xcb_void_cookie_t cookie) {
        auto error = xcb_request_check(c, cookie);
        if (!error) return !xcb_connection_has_error(c);
        free(error);
        return false;
    }

    void release(Buffer& b) {
#ifdef HAVE_XCB_RENDER
        if (b.picture) xcb_render_free_picture(connection, b.picture);
#endif
        if (b.id) xcb_free_pixmap(connection, b.id);
        b = {};
    }

    bool reserve(Buffer& b, int w, int h, bool exact = false) {
        if (b.id && (exact ? b.width == w && b.height == h : b.width >= w && b.height >= h)) return true;
        if (!exact) {
            int cw = (w + 127) & ~127, ch = (h + 127) & ~127;
            if (u64(cw) * ch <= (1ull << 26)) { w = cw; h = ch; }
        }
        auto id = xcb_generate_id(connection);
        if (!success(connection, xcb_create_pixmap_checked(connection, depth, id, drawable, w, h))) return false;
        release(b);
        b.id = id;
        b.width = w;
        b.height = h;
        return true;
    }

    void detach() {
        // Detach follows every PutImage on the wire. The server owns its own
        // mapping, so retiring storage never requires waiting for completion.
        if (segment) xcb_shm_detach(connection, segment);
        if (image) munmap(image, capacity);
        segment = 0;
        image = nullptr;
        busy = false;
    }

    void writable() {
        if (!busy) return;
        // Only needed for back-to-back writes before ShmCompletion arrives.
        free(xcb_get_input_focus_reply(connection, xcb_get_input_focus(connection), nullptr));
        busy = false;
    }

    bool storage(size_t bytes) {
        if (image && bytes <= capacity) return true;
        bytes = std::min<size_t>(1u << 28, std::max(bytes, capacity + capacity / 2));
        int fd = use_shm ? memfd_create("ntemu-x11", MFD_CLOEXEC) : -1;
        void* mapping = MAP_FAILED;
        if (fd >= 0 && !ftruncate(fd, bytes)) mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        xcb_shm_seg_t id = 0;
        if (mapping == MAP_FAILED) {
            if (fd >= 0) close(fd);
            mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mapping == MAP_FAILED) return false;
        } else {
            id = xcb_generate_id(connection);
            // XCB consumes the private fd even if the server rejects it.
            if (!success(connection, xcb_shm_attach_fd_checked(connection, id, fd, 1))) {
                use_shm = false;
                id = 0;
            }
        }
        detach();
        capacity = bytes;
        image = static_cast<u32*>(mapping);
        segment = id;
        return true;
    }

    void upload(xcb_drawable_t target, const u32* data, int stride, int x, int y, int w, int h) {
        if (segment && data == image) {
            upload_sequence = xcb_shm_put_image(connection, target, gc, width, height,
                x, y, w, h, x, y, depth, XCB_IMAGE_FORMAT_Z_PIXMAP, 1, segment, 0).sequence;
            busy = true;
            return;
        }

        // Core request lengths are in four-byte units, as is each XRGB pixel.
        int limit = xcb_get_setup(connection)->maximum_request_length - int(sizeof(xcb_put_image_request_t) / 4);
        if (limit <= 0) return;
        for (int left = x; left < x + w;) {
            int columns = std::min(limit, x + w - left);
            for (int top = y; top < y + h;) {
                int rows = std::min(limit / columns, y + h - top);
                auto pixels = data + top * stride + left;
                if (columns != stride && rows > 1) {
                    tile.resize(columns * rows);
                    for (int i = 0; i < rows; ++i)
                        memcpy(tile.data() + i * columns, pixels + i * stride, columns * sizeof(u32));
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

    void copy(xcb_drawable_t from, xcb_drawable_t to, int w, int h) {
        xcb_copy_area(connection, from, to, gc, 0, 0, 0, 0, w, h);
    }

#ifdef HAVE_XCB_RENDER
    bool picture(Buffer& b) {
        if (b.picture) return true;
        auto id = xcb_generate_id(connection);
        if (!success(connection, xcb_render_create_picture_checked(connection, id, b.id, format, 0, nullptr))) {
            format = 0;
            return false;
        }
        b.picture = id;
        return true;
    }

    bool render(const PreviewGrid& grid) {
        if (!format || !picture(retained) || !picture(preview)) return false;
        bool valid = true;
        preview_tiles(grid, [&](int sx, int sy, int sw, int sh, int dx, int dy, int dw, int dh) {
            if (sw == dw && sh == dh) {
                xcb_copy_area(connection, retained.id, preview.id, gc, sx, sy, dx, dy, dw, dh);
                return;
            }
            // Transform tile-local pixel centres into retained pixmap coordinates.
            // Round down to keep the last sample inside this tile.
            i64 xx = (i64(sw) << 16) / dw, yy = (i64(sh) << 16) / dh;
            if (xx > INT32_MAX || yy > INT32_MAX) { valid = false; return; }
            xcb_render_transform_t transform{i32(xx), 0, sx << 16, 0, i32(yy), sy << 16, 0, 0, 1 << 16};
            xcb_render_set_picture_transform(connection, retained.picture, transform);
            xcb_render_composite(connection, XCB_RENDER_PICT_OP_SRC, retained.picture, XCB_NONE,
                                 preview.picture, 0, 0, 0, 0, dx, dy, dw, dh);
        });
        return valid;
    }
#endif

    bool exact() const { return actual_width == width && actual_height == height; }

    void redraw() {
        int w = actual_width, h = actual_height;
        if (!image || w <= 0 || h <= 0 || w > 32768 || h > 32768 || u64(w) * h > (1ull << 26)) return;
        if (exact()) copy(retained.id, drawable, w, h);
        else {
            auto grid = preview_grid(*state, width, height, w, h, scale.dpi);
            bool buffered = reserve(preview, w, h);
#ifdef HAVE_XCB_RENDER
            if (!buffered || !render(grid))
#endif
            {
                scaled.resize(size_t(w) * h);
                preview_copy(grid, image, scaled.data());
                upload(buffered ? preview.id : drawable, scaled.data(), w, 0, 0, w, h);
            }
            if (buffered) copy(preview.id, drawable, w, h);
        }
#ifdef HAVE_XCB_PRESENT
        // A queued COPY can still land after this immediate redraw. Replay
        // from the latest retained frame, never from the submitted snapshot.
        repair = in_flight;
#endif
#ifdef HAVE_XCB_SYNC
        if (pending_sync) {
            xcb_sync_set_counter(connection, counter, ready);
            pending_sync = false;
        }
#endif
    }

#ifdef HAVE_XCB_PRESENT
    void submit() {
        if (in_flight || !dirty || !exact()) return;
        dirty = false;
        if (!reserve(submitted, width, height, true)) {
            subscription = 0;
            redraw();
            return;
        }
        // COPY completion releases this immutable snapshot. Damage and
        // previews remain independent of Present ownership and pacing.
        auto [x, y, right, bottom] = damage;
        xcb_copy_area(connection, retained.id, submitted.id, gc, x, y, x, y, right - x, bottom - y);
        present_sequence = xcb_present_pixmap(connection, drawable, submitted.id, ++serial, XCB_NONE, XCB_NONE,
            0, 0, XCB_NONE, XCB_NONE, XCB_NONE, XCB_PRESENT_OPTION_COPY, 0, 0, 0, 0, nullptr).sequence;
        in_flight = true;
    }
#endif

    void put(int x, int y, int w, int h) {
        upload(retained.id, image, width, x, y, w, h);
#ifdef HAVE_XCB_PRESENT
        if (subscription) {
            // A new source geometry always snapshots the whole frame, even
            // when the previous damage bounds were for a larger surface.
            if (!dirty || (w == width && h == height)) damage = {x, y, x + w, y + h};
            else {
                damage.left = std::min(damage.left, x);
                damage.top = std::min(damage.top, y);
                damage.right = std::max(damage.right, x + w);
                damage.bottom = std::max(damage.bottom, y + h);
            }
            dirty = true;
        }
#endif
        if (!exact()) {
            redraw();
            return;
        }
#ifdef HAVE_XCB_SYNC
        if (pending_sync) redraw();
#endif
#ifdef HAVE_XCB_PRESENT
        if (subscription) {
            submit();
            return;
        }
#endif
        xcb_copy_area(connection, retained.id, drawable, gc, x, y, x, y, w, h);
    }

public:
    XSurface() = default;
    XSurface(const XSurface&) = delete;
    XSurface& operator=(const XSurface&) = delete;
    void init(xcb_connection_t* c, xcb_window_t window, u8 bits, const XExtensions& ext,
              const DisplayPacket& current, int w, int h) {
        connection = c;
        drawable = window;
        depth = bits;
        state = &current;
        actual_width = w;
        actual_height = h;
        use_shm = ext.shm_event != 0;
#ifdef HAVE_XCB_RENDER
        format = ext.format;
#endif
        gc = xcb_generate_id(c);
        u32 exposures = 0;
        xcb_create_gc(c, gc, window, XCB_GC_GRAPHICS_EXPOSURES, &exposures);
    }

    void uploaded(xcb_shm_seg_t id, unsigned sequence) {
        if (segment == id && upload_sequence == sequence) busy = false;
    }

#ifdef HAVE_XCB_SYNC
    xcb_sync_counter_t enable_sync() {
        auto id = xcb_generate_id(connection);
        if (success(connection, xcb_sync_create_counter_checked(connection, id, {}))) counter = id;
        return counter;
    }

    void sync_request(u32 low, u32 high) {
        if (!counter) return;
        requested = {i32(high), low};
        requested_sync = true;
    }

    void configured() {
        if (!requested_sync) return;
        ready = requested;
        pending_sync = true;
        requested_sync = false;
    }
#endif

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
        if (event.mode == XCB_PRESENT_COMPLETE_MODE_SKIP) repair = true;
        return event.mode != XCB_PRESENT_COMPLETE_MODE_SKIP;
    }

    void failed(unsigned sequence) {
        if (!in_flight || sequence != present_sequence) return;
        subscription = 0;
        in_flight = dirty = false;
        repair = true;
    }
#endif

    void refresh(int w, int h, bool expose) {
        bool repaint = expose || w != actual_width || h != actual_height;
        actual_width = w;
        actual_height = h;
#ifdef HAVE_XCB_SYNC
        repaint |= pending_sync;
#endif
#ifdef HAVE_XCB_PRESENT
        repaint |= repair && !in_flight;
#endif
        if (repaint) redraw();
#ifdef HAVE_XCB_PRESENT
        submit();
#endif
    }

    ~XSurface() {
#ifdef HAVE_XCB_PRESENT
        release(submitted);
#endif
#ifdef HAVE_XCB_SYNC
        if (counter) xcb_sync_destroy_counter(connection, counter);
#endif
        release(retained);
        release(preview);
        detach();
        if (gc) xcb_free_gc(connection, gc);
        if (source) munmap(const_cast<u32*>(source), size_t(source_width) * source_height * sizeof(u32));
    }

    // Without a compositor X ignores the alpha byte. Clip transparent
    // pixels out of the drag image instead of showing a solid black box.
    void drag_shape() {
        auto ext = xcb_get_extension_data(connection, &xcb_shape_id);
        if (!ext || !ext->present) return;
        if (composited) {
            xcb_shape_mask(connection, XCB_SHAPE_SO_SET, XCB_SHAPE_SK_BOUNDING, drawable, 0, 0, XCB_NONE);
            return;
        }
        std::vector<xcb_rectangle_t> runs;
        auto op = XCB_SHAPE_SO_SET;
        auto submit_runs = [&] {
            xcb_shape_rectangles(connection, op, XCB_SHAPE_SK_BOUNDING, XCB_CLIP_ORDERING_UNSORTED,
                                 drawable, 0, 0, runs.size(), runs.data());
            runs.clear();
            op = XCB_SHAPE_SO_UNION;
        };
        for (int y = 0; y < height; ++y) {
            auto row = image + y * width;
            for (int x = 0; x < width;) {
                if (!(row[x] >> 24)) { ++x; continue; }
                int start = x++;
                while (x < width && (row[x] >> 24)) ++x;
                runs.push_back({i16(start), i16(y), u16(x - start), 1});
                if (runs.size() == 4096) submit_runs();
            }
        }
        if (!runs.empty() || op == XCB_SHAPE_SO_SET) submit_runs();
    }

    void composition(bool active) {
        if (active == composited) return;
        composited = active;
        if (image && state->role == WindowRole::DragImage) drag_shape();
        if (image && frame.enabled()) {
            snapshot(0, 0, width, height);
            put(0, 0, width, height);
        }
    }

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
        writable();
        for (int row = y; row < y + h; ++row) {
            int sy = scale.sample(row);
            auto src = source + sy * source_width;
            auto dst = image + row * width;
            if (depth == 24 && scale.dpi == scale.render) memcpy(dst + x, src + x, w * sizeof(u32));
            else if (scale.dpi == 2 * scale.render && depth == 24 && !(x & 1) && !(w & 1)) {
                // Damage edges at 2x cover whole pairs. Copying the previous
                // row would also duplicate a caret drawn over that row.
                for (int i = x; i < x + w; i += 2) dst[i] = dst[i+1] = src[i/2];
            } else if (sy < alpha_side) {
                for (int i = x; i < x + w; ++i) {
                    int sx = scale.sample(i);
                    dst[i] = sx < alpha_side || sx >= source_width-alpha_side ? src[sx] : pixel(src[sx]);
                }
            } else for (int i = x; i < x + w; ++i) dst[i] = pixel(src[scale.sample(i)]);
            if (caret_mask && row >= caret.top && row < caret.bottom)
                for (int i = std::max(x, caret.left); i < std::min(x + w, caret.right); ++i)
                    dst[i] ^= caret_mask;
            if (composited && frame.enabled()) frame.apply(dst, row, x, w);
        }
    }

    void update(const DisplayPacket& p, int fd, const XDpi& dpi) {
        if (p.width <= 0 || p.height <= 0 ||
            p.width > 32768 || p.height > 32768 || u64(p.width) * p.height > (1ull << 26)) return;
        int x = p.x, y = p.y;
        u64 w = p.wp, h = p.lp;
        if (!clip(x, w, p.width) || !clip(y, h, p.height)) return;
        if (p.generation < generation) return;
        size_t bytes = size_t(p.width) * p.height * sizeof(u32);
        struct stat info{};
        if (fstat(fd, &info) || info.st_size < off_t(bytes)) return;
        auto columns = dpi.host(p.width), rows = dpi.host(p.height);
        if (columns <= 0 || rows <= 0 || columns > 32768 || rows > 32768 || u64(columns) * rows > (1ull << 26)) return;
        size_t staging = size_t(columns) * rows * sizeof(u32);
        bool resize = !image || width != columns || height != rows ||
                      source_width != p.width || source_height != p.height ||
                      scale.dpi != dpi.dpi || scale.render != dpi.render;
        if (resize || generation != p.generation || device != info.st_dev || inode != info.st_ino) {
            auto mapping = mmap(nullptr, bytes, PROT_READ, MAP_SHARED, fd, 0);
            if (mapping == MAP_FAILED) return;
            if (resize) {
                // Commit replacement only once both allocations succeed.
                Buffer next;
                bool grow = retained.width < columns || retained.height < rows;
                if ((grow && !reserve(next, columns, rows)) || !storage(staging)) {
                    release(next);
                    munmap(mapping, bytes);
                    return;
                }
                if (next.id) {
                    release(retained);
                    retained = next;
                }
            }
            if (source) munmap(const_cast<u32*>(source), size_t(source_width) * source_height * sizeof(u32));
            if (resize) {
                scale = dpi;
                source_width = p.width;
                source_height = p.height;
                width = columns;
                height = rows;
            }
            source = static_cast<const u32*>(mapping);
            device = info.st_dev;
            inode = info.st_ino;
            generation = p.generation;
            x = y = 0;
            w = p.width;
            h = p.height;
        }
        // Mask only fresh samples from the guest. Retained pixels (including
        // both preview paths) are already premultiplied and must not be masked twice.
        if (resize || frame_mode != p.frame_mode || frame_style != p.style || frame_exstyle != p.exstyle ||
            frame_color != p.frame_color) {
            bool previous = frame.enabled();
            frame.reset(p, width, height, dpi.dpi);
            frame_mode = p.frame_mode;
            frame_style = p.style;
            frame_exstyle = p.exstyle;
            frame_color = p.frame_color;
            if (previous || frame.enabled()) {
                x = y = 0;
                w = p.width;
                h = p.height;
            }
        }
        alpha_side = frame.enabled() ? 0 : alpha_extent(*state, p);

        auto edge = [&](int n) { return dpi.edge(n); };
        caret = {edge(p.caret.left), edge(p.caret.top), edge(p.caret.right), edge(p.caret.bottom)};
        caret_mask = p.caret_mask;
        int right = std::min(width, edge(x + int(w))), bottom = std::min(height, edge(y + int(h)));
        x = edge(x);
        y = edge(y);
        if (x >= right || y >= bottom) return;
        snapshot(x, y, right - x, bottom - y);
        if (!composited && state->role == WindowRole::DragImage) drag_shape();
        put(x, y, right - x, bottom - y);
    }

};

}  // namespace nt
