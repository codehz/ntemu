#pragma once
#include "viewporter.h"
#include "fractional-scale-v1.h"
#include "xdg-output.h"
#include <map>
#include <set>

namespace nt {
void display_send(const DisplayPacket&);

inline int density_edge(int value, u32 from, u32 to) {
    int64_t n = int64_t(value) * to;
    return std::clamp<int64_t>((n + (n < 0 ? -1 : 1) * int64_t(from / 2)) / from, INT_MIN, INT_MAX);
}

struct SurfaceUnits {
    u32 dpi;
    explicit SurfaceUnits(const DisplayPacket& p) : dpi(p.render_dpi ? p.render_dpi : 96) {}
    int logical(int n) const { return density_edge(n, dpi, 96); }
    int size(int n) const { return std::max(1, logical(n)); }
    int guest(int n, int previous) const {
        if (!n) return 0;
        return n == size(previous) ? previous : std::max(1, density_edge(n, 96, dpi));
    }
};

struct DisplayOutputs {
    struct Screen {
        wl_output* output{};
        zxdg_output_v1* logical{};
        DisplayPacket info{};
        int width{}, height{}, factor{1}, transform{};
        int x{}, y{}, lw{}, lh{};
        bool changed{}, placed{};

        void bind(wl_registry* registry, u32 id) {
            info.kind = DisplayPacket::Output;
            info.flags = DisplayPacket::DevicePixels;
            output = static_cast<wl_output*>(wl_registry_bind(registry, id, &wl_output_interface, 2));
            static const wl_output_listener events = {
                [](void* data, wl_output*, int x, int y, int, int, int, const char*, const char*, int t) {
                    auto& s = *static_cast<Screen*>(data);
                    if (!s.logical) { s.x = x; s.y = y; }
                    s.transform = t;
                },
                [](void* data, wl_output*, u32 flags, int w, int h, int) {
                    auto& s = *static_cast<Screen*>(data);
                    if (flags & WL_OUTPUT_MODE_CURRENT) { s.width = w; s.height = h; }
                },
                [](void* data, wl_output*) { static_cast<Screen*>(data)->changed = true; },
                [](void* data, wl_output*, int factor) { static_cast<Screen*>(data)->factor = factor; },
                nullptr, nullptr
            };
            wl_output_add_listener(output, &events, this);
        }
        void attach(zxdg_output_manager_v1* manager) {
            logical = zxdg_output_manager_v1_get_xdg_output(manager, output);
            static const zxdg_output_v1_listener events = {
                [](void* data, zxdg_output_v1*, int x, int y) {
                    auto& p = *static_cast<Screen*>(data);
                    p.x = x; p.y = y;
                },
                [](void* data, zxdg_output_v1*, int w, int h) {
                    auto& p = *static_cast<Screen*>(data);
                    p.lw = w; p.lh = h;
                },
                [](void* data, zxdg_output_v1*) { static_cast<Screen*>(data)->changed = true; },
                nullptr, nullptr
            };
            zxdg_output_v1_add_listener(logical, &events, this);
        }
        void prepare() {
            placed = false;
            if (!changed) return;
            changed = false;
            if (!width) return;
            int w = transform & 1 ? height : width;
            int h = transform & 1 ? width : height;
            if (!logical) { lw = w / factor; lh = h / factor; }
            if (lw <= 0 || lh <= 0) return;
            info.width = w;
            info.height = h;
            info.scale = logical ? density_edge(w, lw, 120) : factor * 120;
        }
        ~Screen() {
            if (logical) zxdg_output_v1_destroy(logical);
            wl_output_destroy(output);
        }
    };
    std::map<u32, Screen> screens;
    zxdg_output_manager_v1* manager{};
    wp_viewporter* viewporter{};
    wp_fractional_scale_manager_v1* fractional{};
    bool removed{};
    u32 next_id = 1;

    // Anchor the logical origin, then join nearest rectangles at their facing
    // edges. Multiplying absolute origins by each output's own scale opens gaps.
    void publish() {
        if (!removed && std::none_of(screens.begin(), screens.end(),
                [](auto& entry) { return entry.second.changed; })) return;
        removed = false;
        for (auto& [id, s] : screens) s.prepare();
        for (;;) {
            Screen *next = nullptr, *base = nullptr;
            int64_t best = INT64_MAX;
            for (auto& [id, s] : screens) {
                if (!s.info.width || s.placed) continue;
                auto consider = [&](Screen* b, int64_t x, int64_t y, int w, int h) {
                    auto dx = std::max({int64_t(0), s.x - x - w, x - s.x - s.lw});
                    auto dy = std::max({int64_t(0), s.y - y - h, y - s.y - s.lh});
                    bool corner = (s.x >= x + w || x >= int64_t(s.x) + s.lw) &&
                                  (s.y >= y + h || y >= int64_t(s.y) + s.lh);
                    auto distance = (dx + dy) * 2 + corner;
                    if (distance < best) { best = distance; base = b; next = &s; }
                };
                for (auto& [key, b] : screens)
                    if (b.placed) consider(&b, b.x, b.y, b.lw, b.lh);
                if (!base) consider(nullptr, 0, 0, 1, 1);
            }
            if (!next) break;
            auto& s = *next;
            auto& p = s.info;
            // The server treats the lowest key as primary. Registry order is
            // arbitrary; assign stable keys starting at the logical origin.
            if (!p.hwnd) p.hwnd = next_id++;
            s.placed = true;
            auto origin = [&](int delta, int span, int pixels, int own, int length) {
                if (delta >= span) return pixels + density_edge(delta - span, 120, base->info.scale);
                if (delta <= -own) return density_edge(delta + own, 120, p.scale) - length;
                if (delta && delta + own == span) return pixels - length;
                return density_edge(delta, 120, delta < 0 ? p.scale : base->info.scale);
            };
            p.x = base ? base->info.x + origin(s.x - base->x, base->lw, base->info.width, s.lw, p.width)
                       : density_edge(s.x, 120, p.scale);
            p.y = base ? base->info.y + origin(s.y - base->y, base->lh, base->info.height, s.lh, p.height)
                       : density_edge(s.y, 120, p.scale);
            display_send(p);
        }
    }

    void bind(wl_registry* registry, u32 id, const char* type, u32 version) {
        auto get = [&](const wl_interface& i) { return wl_registry_bind(registry, id, &i, 1); };
        if (!strcmp(type, wl_output_interface.name) && version >= 2) {
            auto& s = screens[id];
            s.bind(registry, id);
            if (manager) s.attach(manager);
        } else if (!strcmp(type, zxdg_output_manager_v1_interface.name)) {
            manager = static_cast<zxdg_output_manager_v1*>(get(zxdg_output_manager_v1_interface));
            for (auto& [name, s] : screens) s.attach(manager);
        } else if (!strcmp(type, wp_viewporter_interface.name)) {
            viewporter = static_cast<wp_viewporter*>(get(wp_viewporter_interface));
        } else if (!strcmp(type, wp_fractional_scale_manager_v1_interface.name)) {
            fractional = static_cast<wp_fractional_scale_manager_v1*>(get(wp_fractional_scale_manager_v1_interface));
        }
    }
    ~DisplayOutputs() {
        screens.clear();
        if (manager) zxdg_output_manager_v1_destroy(manager);
        if (viewporter) wp_viewporter_destroy(viewporter);
        if (fractional) wp_fractional_scale_manager_v1_destroy(fractional);
    }
};

struct DisplayScale {
    std::set<wl_output*> entered;
    wp_viewport* viewport{};
    wp_fractional_scale_v1* fractional{};
    u32 preferred{}, current{}, monitor{};
    u32 output_scale{};
    bool preferred_changed{};

    void init(wl_surface* surface, DisplayOutputs& outputs) {
        static const wl_surface_listener events = {
            [](void* data, wl_surface*, wl_output* o) { static_cast<DisplayScale*>(data)->entered.insert(o); },
            [](void* data, wl_surface*, wl_output* o) { static_cast<DisplayScale*>(data)->entered.erase(o); },
#ifdef WL_SURFACE_PREFERRED_BUFFER_SCALE_SINCE_VERSION
            nullptr, nullptr
#endif
        };
        wl_surface_add_listener(surface, &events, this);
        if (outputs.viewporter) viewport = wp_viewporter_get_viewport(outputs.viewporter, surface);
        if (outputs.fractional) {
            fractional = wp_fractional_scale_manager_v1_get_fractional_scale(outputs.fractional, surface);
            static const wp_fractional_scale_v1_listener listener = {
                [](void* data, wp_fractional_scale_v1*, u32 scale) {
                    auto& s = *static_cast<DisplayScale*>(data);
                    s.preferred = scale;
                    s.preferred_changed = true;
                }
            };
            wp_fractional_scale_v1_add_listener(fractional, &listener, this);
        }
    }
    void update(DisplayOutputs& outputs, const DisplayPacket& p) {
        u32 id = 0, scale = 0;
        for (auto& [name, s] : outputs.screens) {
            if (!s.info.scale || (!entered.count(s.output) && outputs.screens.size() != 1)) continue;
            u32 candidate = s.info.scale;
            if (!id || (candidate == preferred && scale != preferred) ||
                (scale != preferred && candidate > scale) || (candidate == scale && s.info.hwnd == monitor)) {
                id = s.info.hwnd;
                scale = candidate;
            }
        }
        // A surface has no reliable output before first attach on a multi-head
        // desktop, or between leave and enter. Don't synthesize a 1x transition.
        if (!id) return;
        // Enter/leave and preferred_scale can arrive in separate dispatches.
        // Don't pair an old output's preference with a new output id.
        if (monitor && output_scale != scale && !preferred_changed && preferred != scale)
            preferred = 0;
        output_scale = scale;
        preferred_changed = false;
        if (preferred) scale = preferred;
        if (scale != current || monitor != id) {
            current = scale;
            monitor = id;
            DisplayPacket event{};
            event.kind = DisplayPacket::Scale;
            event.hwnd = p.hwnd;
            event.projection = p.projection;
            event.owner = id;
            event.scale = scale;
            display_send(event);
        }
    }
    ~DisplayScale() {
        if (fractional) wp_fractional_scale_v1_destroy(fractional);
        if (viewport) wp_viewport_destroy(viewport);
    }
};
} // namespace nt
