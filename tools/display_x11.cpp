#include "display_backend.hpp"
#include <xcb/xcb.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>

namespace nt {
namespace {
struct XWindow {
    xcb_window_t xid{};
    DisplayPacket state{};
};

struct XHost {
    xcb_connection_t* c;
    xcb_screen_t* screen;
    std::map<u64, XWindow> windows;
    std::map<xcb_window_t, u64> handles;
    std::map<std::string, xcb_atom_t, std::less<>> atoms;

    XHost(xcb_connection_t* connection, xcb_screen_t* root) : c(connection), screen(root) {}

    xcb_atom_t atom(const char* name) {
        auto it = atoms.find(name);
        if (it != atoms.end()) return it->second;
        auto r = xcb_intern_atom_reply(c, xcb_intern_atom(c, false, strlen(name), name), nullptr);
        if (!r) return XCB_NONE;
        auto id = r->atom;
        free(r);
        atoms.emplace(name, id);
        return id;
    }

    void property(xcb_window_t id, const char* name, xcb_atom_t type, std::initializer_list<u32> values) {
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, id, atom(name), type, 32, values.size(), values.begin());
    }

    void show(const DisplayPacket& p) {
        if (p.width <= 0 || p.height <= 0 || p.width > 32768 || p.height > 32768) return;
        auto& w = windows[p.hwnd];
        bool create = !w.xid;
        if (create) {
            w.xid = xcb_generate_id(c);
            handles.emplace(w.xid, p.hwnd);
            u32 mask = XCB_EVENT_MASK_EXPOSURE | XCB_EVENT_MASK_STRUCTURE_NOTIFY;
            xcb_create_window(c, screen->root_depth, w.xid, screen->root, p.x, p.y, p.width, p.height,
                              0, XCB_WINDOW_CLASS_INPUT_OUTPUT, screen->root_visual, XCB_CW_EVENT_MASK, &mask);
            property(w.xid, "WM_PROTOCOLS", XCB_ATOM_ATOM, {atom("WM_DELETE_WINDOW")});
        }
        xcb_change_property(c, XCB_PROP_MODE_REPLACE, w.xid, atom("_NET_WM_NAME"), atom("UTF8_STRING"),
                            8, strlen(p.title), p.title);
        w.state = p;
        if (create) xcb_map_window(c, w.xid);
    }

    void receive(const DisplayPacket& p, int fd) {
        if (p.kind == DisplayPacket::Show) return show(p);
        auto it = windows.find(p.hwnd);
        if (it == windows.end() || it->second.state.projection != p.projection) return;
        auto& w = it->second;
        if (p.kind == DisplayPacket::Hide) {
            handles.erase(w.xid);
            xcb_destroy_window(c, w.xid);
            windows.erase(it);
        }
    }

    void event(xcb_generic_event_t* e) {
        auto type = e->response_type & 127;
        if (!type) {
            auto err = reinterpret_cast<xcb_generic_error_t*>(e);
            fprintf(stderr, "ntdisplay: X error %u on request %u\n", err->error_code, err->major_code);
            return;
        }
        if (type == XCB_CLIENT_MESSAGE) {
            auto m = reinterpret_cast<xcb_client_message_event_t*>(e);
            auto hit = handles.find(m->window);
            if (hit == handles.end() || m->type != atom("WM_PROTOCOLS") || m->data.data32[0] != atom("WM_DELETE_WINDOW")) return;
            DisplayPacket p{};
            p.kind = DisplayPacket::Message;
            p.message = 0x10;
            p.hwnd = hit->second;
            p.projection = windows.at(p.hwnd).state.projection;
            display_send(p);
        }
    }

    int run() {
        while (!xcb_connection_has_error(c)) {
            for (int n = 0; n < 128; ++n) {
                auto e = xcb_poll_for_event(c);
                if (!e) break;
                event(e);
                free(e);
            }
            if (!flush_events() || xcb_flush(c) <= 0) break;
            pollfd fds[] = {{xcb_get_file_descriptor(c), POLLIN, 0}, {channel, POLLIN, 0}};
            if (!outgoing.empty()) fds[1].events |= POLLOUT;
            if (poll(fds, 2, 20) < 0 && errno != EINTR) break;
            if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) break;
            if (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) return 0;
            if ((fds[1].revents & POLLIN) && !receive_packet([&](auto& p, int fd) { receive(p, fd); })) return 0;
        }
        return 1;
    }
};
} // namespace
} // namespace nt

int run_x11() {
    int index = 0;
    auto c = xcb_connect(nullptr, &index);
    int status = -1;
    if (!xcb_connection_has_error(c)) {
        auto screen = xcb_setup_roots_iterator(xcb_get_setup(c));
        while (index-- && screen.rem) xcb_screen_next(&screen);
        if (screen.rem && (screen.data->root_depth == 24 || screen.data->root_depth == 32))
            status = nt::XHost(c, screen.data).run();
    }
    xcb_disconnect(c);
    return status;
}
