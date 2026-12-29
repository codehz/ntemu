#pragma once
#include "display_x11_dpi.hpp"
#include "display.hpp"
#include <xcb/xcb.h>
#include <xcb/randr.h>
#include <algorithm>
#include <cstdlib>
#include <vector>

namespace nt {
struct XOutputs {
    // Add to guest desktop coordinates to obtain X root coordinates.
    i32 origin_x{}, origin_y{};

    XDpi& dpi;
    XOutputs(xcb_connection_t* connection, xcb_screen_t* screen, XDpi& scale) : dpi(scale), c(connection), root(screen) {
        u32 mask = XCB_EVENT_MASK_PROPERTY_CHANGE;
        xcb_change_window_attributes(c, root->root, XCB_CW_EVENT_MASK, &mask);
        auto* ext = xcb_get_extension_data(c, &xcb_randr_id);
        if (ext && ext->present) {
            auto* v = xcb_randr_query_version_reply(c, xcb_randr_query_version(c, 1, 5), nullptr);
            if (v) {
                base = ext->first_event;
                unsigned mask = XCB_RANDR_NOTIFY_MASK_SCREEN_CHANGE;
                if (v->major_version > 1 || v->minor_version >= 5) {
                    monitors = true;
                    mask |= XCB_RANDR_NOTIFY_MASK_CRTC_CHANGE | XCB_RANDR_NOTIFY_MASK_OUTPUT_CHANGE |
                            XCB_RANDR_NOTIFY_MASK_RESOURCE_CHANGE;
                }
                xcb_randr_select_input(c, root->root, mask);
                std::free(v);
            }
        }
    }

    // The backend must publish composition capabilities before any Output.
    void start() {
        refresh();
    }

    bool event(const xcb_generic_event_t* e) {
        int type = e->response_type & 0x7f;
        if (type == XCB_PROPERTY_NOTIFY) {
            auto change = reinterpret_cast<const xcb_property_notify_event_t*>(e);
            if (change->window != root->root || change->atom != XCB_ATOM_RESOURCE_MANAGER) return false;
            XDpi next(c, root); // preserves an explicit NTEMU_X11_DPI override
            if (next.dpi == dpi.dpi) return false;
            dpi = next;
            for (const auto& o : active) publish(o);
            return true;
        }
        if (!base || (type != base + XCB_RANDR_SCREEN_CHANGE_NOTIFY && type != base + XCB_RANDR_NOTIFY))
            return false;
        return refresh();
    }

    void scale(const DisplayPacket& state, const XDpi& projection) const {
        int x = projection.host(state.x), y = projection.host(state.y);
        int width = projection.host(state.width), height = projection.host(state.height);
        const Output* best = nullptr;
        int64_t area = -1, distance = 0;
        for (const auto& o : active) {
            auto dx = std::min<int64_t>(int64_t(x) + std::max(1, width), o.x + o.width) - std::max(x, o.x);
            auto dy = std::min<int64_t>(int64_t(y) + std::max(1, height), o.y + o.height) - std::max(y, o.y);
            auto overlap = dx > 0 && dy > 0 ? dx * dy : 0;
            auto gap = (dx < 0 ? -dx : 0) + (dy < 0 ? -dy : 0);
            if (overlap > area || (overlap == area && gap < distance)) {
                best = &o;
                area = overlap;
                distance = gap;
            }
        }
        DisplayPacket p{};
        p.kind = DisplayPacket::Scale;
        p.hwnd = state.hwnd;
        p.projection = state.projection;
        p.owner = best->id;
        p.scale = dpi.units();
        if (dpi.dpi != projection.dpi) p.flags |= DisplayPacket::Reproject;
        display_send(p);
    }

private:
    struct Output {
        u64 id;
        i32 x, y, width, height;
        bool operator==(const Output&) const = default;
    };
    xcb_connection_t* c;
    xcb_screen_t* root;
    int base{};
    bool monitors{};
    std::vector<Output> active;

    void publish(const Output& o) const {
        DisplayPacket p{};
        p.kind = DisplayPacket::Output;
        p.flags = DisplayPacket::DevicePixels;
        p.hwnd = o.id;
        p.x = o.x;
        p.y = o.y;
        p.width = o.width;
        p.height = o.height;
        p.scale = dpi.units();
        display_send(p);
    }

    bool refresh() {
        std::vector<Output> next;
        if (monitors) {
            auto cookie = xcb_randr_get_monitors(c, root->root, 1);
            auto* reply = xcb_randr_get_monitors_reply(c, cookie, nullptr);
            if (!reply && !active.empty()) return false;
            if (reply) {
                for (auto it = xcb_randr_get_monitors_monitors_iterator(reply); it.rem;
                     xcb_randr_monitor_info_next(&it)) {
                    const auto& m = *it.data;
                    if (!m.width || !m.height) continue;
                    next.push_back({m.name, m.x, m.y, m.width, m.height});
                    if (m.primary) std::swap(next.front(), next.back());
                }
                std::free(reply);
            }
        }
        if (next.empty()) {
            auto* g = xcb_get_geometry_reply(c, xcb_get_geometry(c, root->root), nullptr);
            next.push_back({1, 0, 0, g ? g->width : root->width_in_pixels,
                            g ? g->height : root->height_in_pixels});
            std::free(g);
        }
        // The server treats the smallest output key as primary. Keep the
        // monitor atom in the low bits so secondary IDs survive reordering.
        i32 x = next.front().x, y = next.front().y;
        for (auto& o : next) {
            if (&o != &next.front()) o.id |= u64(1) << 32;
            o.x -= x;
            o.y -= y;
        }
        std::sort(next.begin(), next.end(), [](const Output& a, const Output& b) { return a.id < b.id; });
        if (next == active && x == origin_x && y == origin_y) return false;
        origin_x = x;
        origin_y = y;
        for (const auto& old : active) {
            if (std::any_of(next.begin(), next.end(), [&](const Output& o) { return o.id == old.id; })) continue;
            DisplayPacket removed{};
            removed.kind = DisplayPacket::Output;
            removed.flags |= DisplayPacket::DevicePixels;
            removed.hwnd = old.id;
            display_send(removed);
        }
        for (const auto& o : next) {
            if (std::find(active.begin(), active.end(), o) != active.end()) continue;
            publish(o);
        }
        active.swap(next);
        return true;
    }
};
} // namespace nt
