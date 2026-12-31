#pragma once
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <unistd.h>
#include "viewporter.h"
#include <wayland-cursor.h>
#if __has_include("cursor-shape-v1.h")
#include "cursor-shape-v1.h"
#endif
#include "cursor.hpp"

namespace nt {
// Immutable storage: the compositor retains its mapping after proxy
// destruction. No need to wait for release before replacing the image.
struct WaylandBitmap {
    wl_buffer* buffer{};
    u64 seq{};
    int width{}, height{}, hot_x{}, hot_y{};
    u32 dpi{};

    void clear() {
        if (buffer) wl_buffer_destroy(buffer);
        buffer = nullptr;
    }
    ~WaylandBitmap() { clear(); }
    bool load(wl_shm* shm, const DisplayPacket& p, int fd) {
        if (buffer && seq == p.wp && dpi == p.render_dpi) return true;
        // libwayland-server maps wl_shm pools read/write. Keep the server's
        // sealed snapshot private and give the compositor a writable copy.
        int storage = memfd_create("ntemu-cursor-shm", MFD_CLOEXEC);
        if (storage < 0) return false;
        off_t offset = 0;
        int bytes = p.width * p.height * 4;
        auto pool = sendfile(storage, fd, &offset, bytes) == bytes ? wl_shm_create_pool(shm, storage, bytes) : nullptr;
        close(storage);
        if (!pool) return false;
        auto next = wl_shm_pool_create_buffer(pool, 0, p.width, p.height, p.width * 4, WL_SHM_FORMAT_ARGB8888);
        wl_shm_pool_destroy(pool);
        if (!next) return false;
        clear();
        buffer = next;
        seq = p.wp;
        width = p.width;
        height = p.height;
        hot_x = p.x;
        hot_y = p.y;
        dpi = p.render_dpi;
        return true;
    }
};

// Bitmap fallback for older compositors and for the separate DND icon surface.
struct WaylandCursorTheme {
    wl_cursor_theme* theme{};
    int scale{};

    ~WaylandCursorTheme() { if (theme) wl_cursor_theme_destroy(theme); }

    void load(wl_shm* shm, u32 scale120) {
        int next = std::clamp(int((scale120 + 119) / 120), 1, 8);
        if (scale == next) return;
        if (theme) wl_cursor_theme_destroy(theme);
        scale = next;
        int size = 24;
        if (auto value = getenv("XCURSOR_SIZE")) {
            char* end;
            long n = std::strtol(value, &end, 10);
            if (!*end && n > 0 && n <= 512) size = int(n);
        }
        theme = wl_cursor_theme_load(getenv("XCURSOR_THEME"), size * scale, shm);
    }

    wl_cursor* lookup(int edge, u32 id = 32512) const {
        if (!theme) return nullptr;
        // HTLEFT through HTBOTTOMRIGHT, then fall back to the standard arrow.
        static constexpr const char* names[][2] = {
            {"w-resize", "left_side"}, {"e-resize", "right_side"}, {"n-resize", "top_side"},
            {"nw-resize", "top_left_corner"}, {"ne-resize", "top_right_corner"},
            {"s-resize", "bottom_side"}, {"sw-resize", "bottom_left_corner"}, {"se-resize", "bottom_right_corner"},
        };
        auto style = cursor_style(id);
        const char* app[] = {style.name, style.alias};
        const auto& candidates = edge ? names[edge - 10] : app;
        for (auto name : candidates) {
            auto cursor = wl_cursor_theme_get_cursor(theme, name);
            if (cursor && cursor->image_count) return cursor;
        }
        return edge || id != 32512 ? lookup(0) : nullptr;
    }

    int buffer_scale(const wl_cursor_image* image) const {
        return image->width % scale || image->height % scale ? 1 : scale;
    }
};

struct WaylandCursor {
#if __has_include("cursor-shape-v1.h")
    wp_cursor_shape_manager_v1* manager{};
    wp_cursor_shape_device_v1* device{};
    u32 global{};
#endif
    WaylandCursorTheme theme;
    wl_surface* surface{};
    wl_surface* bitmap_surface{};
    wp_viewport* bitmap_viewport{};
    u32 serial{}, style{};
    u64 presented_seq{};
    u32 presented_dpi{};
    int hit = -1;

    using Clock = std::chrono::steady_clock;
    using Ms = std::chrono::milliseconds;
    wl_cursor* animated{};
    Clock::time_point start{}, next{};

    void invalidate() { hit = -1; presented_seq = 0; animated = nullptr; }

    int timeout(int other) const {
        if (!animated) return other;
        auto ms = std::clamp<i64>(std::chrono::ceil<Ms>(next - Clock::now()).count(), 0, INT_MAX);
        return other < 0 ? int(ms) : std::min(other, int(ms));
    }

    void bind(wl_registry* registry, u32 id, const char* type) {
#if __has_include("cursor-shape-v1.h")
        if (!manager && !strcmp(type, wp_cursor_shape_manager_v1_interface.name)) {
            manager = static_cast<wp_cursor_shape_manager_v1*>(wl_registry_bind(
                registry, id, &wp_cursor_shape_manager_v1_interface, 1));
            global = id;
            invalidate();
        }
#endif
    }

    void release_pointer() {
#if __has_include("cursor-shape-v1.h")
        if (device) wp_cursor_shape_device_v1_destroy(device);
        device = nullptr;
#endif
        invalidate();
    }

    void remove(u32 id) {
#if __has_include("cursor-shape-v1.h")
        if (manager && global == id) {
            release_pointer();
            wp_cursor_shape_manager_v1_destroy(manager);
            manager = nullptr;
        }
#endif
    }

    ~WaylandCursor() {
#if __has_include("cursor-shape-v1.h")
        remove(global);
#endif
        if (bitmap_viewport) wp_viewport_destroy(bitmap_viewport);
        if (bitmap_surface) wl_surface_destroy(bitmap_surface);
        if (surface) wl_surface_destroy(surface);
    }

    void set_bitmap(wl_pointer* ptr, u32 enter, wl_cursor_image* image,
                    wl_compositor* compositor) {
        if (!image) return;
        int scale = theme.buffer_scale(image);
        if (!surface) surface = wl_compositor_create_surface(compositor);
        wl_surface_set_buffer_scale(surface, scale);
        wl_pointer_set_cursor(ptr, enter, surface, image->hotspot_x / scale, image->hotspot_y / scale);
        wl_surface_attach(surface, wl_cursor_image_get_buffer(image), 0, 0);
        wl_surface_damage(surface, 0, 0, image->width / scale, image->height / scale);
        wl_surface_commit(surface);
    }

    // Without cursor-shape the client owns the Xcursor theme's animation.
    void animate(wl_pointer* ptr, u32 enter, wl_compositor* compositor) {
        auto now = Clock::now();
        if (!animated || now < next) return;
        u32 delay = 0;
        auto elapsed = std::chrono::duration_cast<Ms>(now - start);
        int frame = wl_cursor_frame_and_duration(animated, u32(elapsed.count()), &delay);
        next = start + elapsed + Ms(std::max(1u, delay));
        set_bitmap(ptr, enter, animated->images[frame], compositor);
    }

    // Hotspots and viewport destinations are surface-local, not output pixels.
    void set_bitmap_cursor(wl_pointer* ptr, u32 enter, const WaylandBitmap& b,
                           wl_compositor* compositor, wp_viewporter* viewporter) {
        if (!bitmap_surface) {
            bitmap_surface = wl_compositor_create_surface(compositor);
            if (!bitmap_surface) return;
            if (viewporter) bitmap_viewport = wp_viewporter_get_viewport(viewporter, bitmap_surface);
        }
        int width = b.width, height = b.height;
        if (bitmap_viewport) {
            width = std::max(1, density_edge(b.width, b.dpi, 96));
            height = std::max(1, density_edge(b.height, b.dpi, 96));
            wp_viewport_set_destination(bitmap_viewport, width, height);
        } else {
            int factor = std::max(1u, (b.dpi + 48) / 96);
            if (width % factor || height % factor) factor = 1;
            wl_surface_set_buffer_scale(bitmap_surface, factor);
            width /= factor;
            height /= factor;
        }
        int x = std::min(width - 1, density_edge(b.hot_x, b.width, width));
        int y = std::min(height - 1, density_edge(b.hot_y, b.height, height));
        wl_pointer_set_cursor(ptr, enter, bitmap_surface, x, y);
        wl_surface_attach(bitmap_surface, b.buffer, 0, 0);
        wl_surface_damage(bitmap_surface, 0, 0, width, height);
        wl_surface_commit(bitmap_surface);
        presented_seq = b.seq;
        presented_dpi = b.dpi;
        serial = enter;
        hit = -1;
    }

#if __has_include("cursor-shape-v1.h")
    bool shape_for(int in_hit, u32 in_style, wp_cursor_shape_device_v1_shape& shape) const {
        static constexpr wp_cursor_shape_device_v1_shape edges[] = {
            WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_W_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_E_RESIZE,
            WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_N_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NW_RESIZE,
            WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NE_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_S_RESIZE,
            WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_SW_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_SE_RESIZE,
        };
        if (in_hit > 0) {
            if (in_hit < 10 || in_hit > 17) return false;
            shape = edges[in_hit - 10];
            return true;
        }
        switch (in_style) {
        case 32512: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_DEFAULT; return true;
        case 32513: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_TEXT; return true;
        case 32514: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_WAIT; return true;
        case 32515: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_CROSSHAIR; return true;
        case 32642: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NWSE_RESIZE; return true;
        case 32643: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NESW_RESIZE; return true;
        case 32644: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_EW_RESIZE; return true;
        case 32645: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NS_RESIZE; return true;
        case 32648: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NOT_ALLOWED; return true;
        case 32649: case 32671: case 32672: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_POINTER; return true;
        case 32650: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_PROGRESS; return true;
        case 32651: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_HELP; return true;
        case 32640: case 32646: shape = WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_MOVE; return true;
        default: return false;
        }
    }
#endif

    void set(wl_pointer* ptr, u32 enter, int edge, u32 id, u32 scale120, wl_compositor* compositor,
             wl_shm* shm, const WaylandBitmap& bitmap, wp_viewporter* viewporter) {
        if (!edge && bitmap.buffer) {
            if (presented_seq == bitmap.seq && presented_dpi == bitmap.dpi && serial == enter) return;
            animated = nullptr;
            set_bitmap_cursor(ptr, enter, bitmap, compositor, viewporter);
            return;
        }
        presented_seq = 0;
        // An edge and an application shape are mutually exclusive. Zero
        // means hidden only when no host resize edge is active.
        bool changed = serial != enter || hit != edge || (!edge && style != id);
        if (changed) animated = nullptr;
        serial = enter;
        hit = edge;
        style = id;
        if (!edge && !id) {
            if (changed) wl_pointer_set_cursor(ptr, enter, nullptr, 0, 0);
            return;
        }
#if __has_include("cursor-shape-v1.h")
        wp_cursor_shape_device_v1_shape shape;
        if (manager && shape_for(edge, id, shape)) {
            if (!changed) return;
            if (!device) device = wp_cursor_shape_manager_v1_get_pointer(manager, ptr);
            wp_cursor_shape_device_v1_set_shape(device, enter, shape);
            return;
        }
#endif
        int previous = theme.scale;
        theme.load(shm, scale120);
        if (!changed && previous == theme.scale) return;
        animated = nullptr;
        auto cursor = theme.lookup(edge, id);
        if (!cursor) return;
        if (cursor->image_count == 1) return set_bitmap(ptr, enter, cursor->images[0], compositor);
        animated = cursor;
        start = next = Clock::now();
        animate(ptr, enter, compositor);
    }
};
} // namespace nt
