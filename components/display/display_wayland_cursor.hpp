#pragma once
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <wayland-cursor.h>
#if __has_include("cursor-shape-v1.h")
#include "cursor-shape-v1.h"
#endif

namespace nt {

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

    wl_cursor_image* image(int edge) const {
        if (!theme) return nullptr;
        // HTLEFT through HTBOTTOMRIGHT, then fall back to the standard arrow.
        static constexpr const char* names[][2] = {
            {"w-resize", "left_side"}, {"e-resize", "right_side"}, {"n-resize", "top_side"},
            {"nw-resize", "top_left_corner"}, {"ne-resize", "top_right_corner"},
            {"s-resize", "bottom_side"}, {"sw-resize", "bottom_left_corner"}, {"se-resize", "bottom_right_corner"},
            {"default", "left_ptr"}
        };
        for (auto name : names[edge ? edge - 10 : 8]) {
            auto cursor = wl_cursor_theme_get_cursor(theme, name);
            if (cursor && cursor->image_count) return cursor->images[0];
        }
        return edge ? image(0) : nullptr;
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
    u32 serial{};
    int edge = -1;

    void invalidate() { edge = -1; }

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
        if (surface) wl_surface_destroy(surface);
    }

    void set(wl_pointer* pointer, u32 enter, int hit, u32 scale120, wl_compositor* compositor, wl_shm* shm) {
        bool changed = serial != enter || edge != hit;
        serial = enter;
        edge = hit;
#if __has_include("cursor-shape-v1.h")
        if (manager) {
            if (!changed) return;
            static constexpr wp_cursor_shape_device_v1_shape shapes[] = {
                WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_W_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_E_RESIZE,
                WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_N_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NW_RESIZE,
                WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NE_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_S_RESIZE,
                WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_SW_RESIZE, WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_SE_RESIZE
            };
            if (!device) device = wp_cursor_shape_manager_v1_get_pointer(manager, pointer);
            auto shape = hit ? shapes[hit - 10] : WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_DEFAULT;
            wp_cursor_shape_device_v1_set_shape(device, enter, shape);
            return;
        }
#endif
        int previous = theme.scale;
        theme.load(shm, scale120);
        if (!changed && previous == theme.scale) return;
        auto image = theme.image(hit);
        if (!image) return;
        int scale = theme.buffer_scale(image);
        if (!surface) surface = wl_compositor_create_surface(compositor);
        wl_surface_set_buffer_scale(surface, scale);
        wl_pointer_set_cursor(pointer, enter, surface, image->hotspot_x / scale, image->hotspot_y / scale);
        wl_surface_attach(surface, wl_cursor_image_get_buffer(image), 0, 0);
        wl_surface_damage(surface, 0, 0, image->width / scale, image->height / scale);
        wl_surface_commit(surface);
    }
};
} // namespace nt
