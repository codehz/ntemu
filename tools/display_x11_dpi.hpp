#pragma once
#include "display.hpp"
#include <xcb/xcb.h>
#include <algorithm>
#include <cstdlib>
#include <string>

namespace nt {
// XWayland may already be scaled by the compositor. Use the desktop's X11
// resource instead of inferring its logical scale from panel millimetres.
struct XDpi {
    int dpi = 96;
    int render = 96;
    XDpi() = default;
    XDpi window(u32 render_dpi) const {
        auto result = *this;
        result.render = render_dpi ? int(render_dpi) : 96;
        return result;
    }
    u32 units() const { return (dpi * 120 + 48) / 96; }
    XDpi(xcb_connection_t* c, xcb_screen_t* screen) {
        if (auto value = getenv("NTEMU_X11_DPI"); value && parse(value)) return;
        auto cookie = xcb_get_property(c, false, screen->root, XCB_ATOM_RESOURCE_MANAGER,
                                       XCB_ATOM_STRING, 0, 65536);
        auto reply = xcb_get_property_reply(c, cookie, nullptr);
        if (!reply) return;
        std::string resources(static_cast<char*>(xcb_get_property_value(reply)), xcb_get_property_value_length(reply));
        free(reply);
        for (size_t i = 0; i < resources.size();) {
            if (!resources.compare(i, 8, "Xft.dpi:") && parse(resources.c_str() + i + 8)) break;
            i = resources.find('\n', i);
            if (i == std::string::npos) break;
            ++i;
        }
    }
    bool parse(const char* value) {
        char* end;
        auto v = std::strtod(value, &end);
        if (!(v >= 96 && v <= 480) || (*end && *end != '\n' && *end != ' ')) return false;
        dpi = int(v + 0.5);
        return true;
    }
    int host(int x) const {
        return int(std::clamp<i64>((i64(x) * dpi + (x < 0 ? -render : render) / 2) / render, INT32_MIN, INT32_MAX));
    }
    int guest(int x) const { return int((i64(x) * render + (x < 0 ? -dpi : dpi) / 2) / dpi); }
    int sample(int x) const { return int((i64(x) * render - (x < 0 ? dpi - 1 : 0)) / dpi); }
    // Invert floor(dst * render / dpi) for half-open source regions.
    int edge(int x) const {
        return int(std::clamp<i64>((i64(x) * dpi + (x > 0 ? render - 1 : 0)) / render, INT32_MIN, INT32_MAX));
    }
};
} // namespace nt
