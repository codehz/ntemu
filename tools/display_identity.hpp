#pragma once
#if __has_include("xdg-toplevel-icon-v1.h")
#include "xdg-toplevel-icon-v1.h"
#endif

namespace nt {
struct DisplayIdentity {
#if __has_include("xdg-toplevel-icon-v1.h")
    xdg_toplevel_icon_manager_v1* icons{};
    ~DisplayIdentity() { if (icons) xdg_toplevel_icon_manager_v1_destroy(icons); }
#endif
    void bind(wl_registry* registry, u32 id, const char* type) {
#if __has_include("xdg-toplevel-icon-v1.h")
        if (!strcmp(type, xdg_toplevel_icon_manager_v1_interface.name)) {
            icons = static_cast<xdg_toplevel_icon_manager_v1*>(wl_registry_bind(
                registry, id, &xdg_toplevel_icon_manager_v1_interface, 1));
        }
#endif
    }
    void apply(xdg_toplevel* top, const DisplayPacket& p, const DisplayPacket& old) {
        if (strcmp(old.title, p.title)) xdg_toplevel_set_title(top, p.title);
        if (!strcmp(old.app, p.app)) return;
        xdg_toplevel_set_app_id(top, p.app);
#if __has_include("xdg-toplevel-icon-v1.h")
        if (icons && *p.app) {
            auto icon = xdg_toplevel_icon_manager_v1_create_icon(icons);
            xdg_toplevel_icon_v1_set_name(icon, p.app);
            xdg_toplevel_icon_manager_v1_set_icon(icons, top, icon);
            xdg_toplevel_icon_v1_destroy(icon);
        }
#endif
    }
};
} // namespace nt
