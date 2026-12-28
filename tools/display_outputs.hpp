#pragma once
#include "viewporter.h"
#include "fractional-scale-v1.h"
#include "xdg-output.h"
#include <map>
#include <set>

namespace nt {
void display_send(const DisplayPacket&);

struct DisplayOutputs {
    struct Screen {
        wl_output* output{};
        zxdg_output_v1* logical{};
        DisplayPacket info{};
        int width{}, height{}, factor{1}, transform{};
        bool changed{};

        void bind(wl_registry* registry, u32 id) {
            info.kind = DisplayPacket::Output;
            info.hwnd = id;
            output = static_cast<wl_output*>(wl_registry_bind(registry, id, &wl_output_interface, 2));
            static const wl_output_listener events = {
                [](void* data, wl_output*, int x, int y, int, int, int, const char*, const char*, int t) {
                    auto& s = *static_cast<Screen*>(data);
                    if (!s.logical) { s.info.x = x; s.info.y = y; }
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
                    auto& p = static_cast<Screen*>(data)->info;
                    p.x = x; p.y = y;
                },
                [](void* data, zxdg_output_v1*, int w, int h) {
                    auto& p = static_cast<Screen*>(data)->info;
                    p.width = w; p.height = h;
                },
                [](void* data, zxdg_output_v1*) { static_cast<Screen*>(data)->changed = true; },
                nullptr, nullptr
            };
            zxdg_output_v1_add_listener(logical, &events, this);
        }
        void publish() {
            if (!changed || !width) return;
            int w = transform & 1 ? height : width;
            int h = transform & 1 ? width : height;
            if (!logical) { info.width = w / factor; info.height = h / factor; }
            if (info.width <= 0 || info.height <= 0) return;
            info.scale = (int64_t(w) * 120 + info.width / 2) / info.width;
            display_send(info);
            changed = false;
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
    int width{}, height{};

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
        if (viewport && outputs.fractional) {
            fractional = wp_fractional_scale_manager_v1_get_fractional_scale(outputs.fractional, surface);
            static const wp_fractional_scale_v1_listener listener = {
                [](void* data, wp_fractional_scale_v1*, u32 scale) { static_cast<DisplayScale*>(data)->preferred = scale; }
            };
            wp_fractional_scale_v1_add_listener(fractional, &listener, this);
        }
    }
    void update(wl_surface* surface, DisplayOutputs& outputs, const DisplayPacket& p) {
        u32 id = 0, scale = 0;
        for (auto& [name, s] : outputs.screens) {
            if (!entered.count(s.output)) continue;
            u32 candidate = viewport ? s.info.scale : s.factor * 120;
            if (!id || candidate > scale) { id = name; scale = candidate; }
        }
        if (preferred) scale = preferred;
        if (!scale) scale = 120;
        if (scale != current || monitor != id) {
            current = scale;
            monitor = id;
            DisplayPacket event{};
            event.kind = DisplayPacket::Scale;
            event.hwnd = p.hwnd;
            event.owner = id;
            event.scale = scale;
            display_send(event);
            if (!viewport) wl_surface_set_buffer_scale(surface, scale / 120);
        }
        if (viewport && (width != p.width || height != p.height)) {
            width = p.width; height = p.height;
            wp_viewport_set_destination(viewport, width, height);
        }
    }
    ~DisplayScale() {
        if (fractional) wp_fractional_scale_v1_destroy(fractional);
        if (viewport) wp_viewport_destroy(viewport);
    }
};
} // namespace nt
