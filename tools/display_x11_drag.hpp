#pragma once
#include "display.hpp"
#include <chrono>
#include <string>
#include <xcb/xcb.h>

namespace nt {
namespace {
struct XDrag {
    using Clock = std::chrono::steady_clock;
    xcb_connection_t* c;
    xcb_window_t root;
    xcb_atom_t aware{}, enter{}, leave{}, position{}, status{}, drop{}, finished{}, selection{},
               types{}, actions{}, copy{}, uri{}, targets{}, proxy{};
    struct Incoming {
        xcb_window_t source{}, window{}, requestor{};
        u64 projection{};
        i16 x{}, y{};
        bool offered{}, accepted{};
        Clock::time_point deadline{};
    } in;
    struct Outgoing {
        xcb_window_t origin{}, owner{}, target{}, recipient{};
        std::string data;
        u32 point{}, time{}, version{};
        bool outside{}, waiting{}, pending{}, accepted{}, released{}, dropped{};
        Clock::time_point deadline{};
    } out;

    template<class Atom> XDrag(xcb_connection_t* conn, xcb_window_t r, Atom atom) : c(conn), root(r) {
        if (!host_drag_enabled()) return;
        aware = atom("XdndAware");
        enter = atom("XdndEnter");
        leave = atom("XdndLeave");
        position = atom("XdndPosition");
        status = atom("XdndStatus");
        drop = atom("XdndDrop");
        finished = atom("XdndFinished");
        selection = atom("XdndSelection");
        types = atom("XdndTypeList");
        actions = atom("XdndActionList");
        copy = atom("XdndActionCopy");
        uri = atom("text/uri-list");
        targets = atom("TARGETS");
        proxy = atom("XdndProxy");
    }

    void advertise(xcb_window_t window) {
        const u32 version = 5;
        if (aware) xcb_change_property(c, XCB_PROP_MODE_REPLACE, window, aware, XCB_ATOM_ATOM, 32, 1, &version);
    }

    xcb_window_t helper() {
        auto id = xcb_generate_id(c);
        xcb_create_window(c, 0, id, root, 0, 0, 1, 1, 0, XCB_WINDOW_CLASS_INPUT_ONLY, 0, 0, nullptr);
        return id;
    }

    void send(xcb_window_t window, xcb_atom_t type, u32 a, u32 b = 0, u32 d = 0, u32 e = 0, u32 f = 0,
              xcb_window_t recipient = 0) {
        xcb_client_message_event_t m{};
        m.response_type = XCB_CLIENT_MESSAGE;
        m.format = 32;
        m.window = window;
        m.type = type;
        u32 words[] = {a, b, d, e, f};
        std::memcpy(m.data.data32, words, sizeof(words));
        xcb_send_event(c, false, recipient ? recipient : window, 0, reinterpret_cast<const char*>(&m));
    }

    u32 property(xcb_window_t window, xcb_atom_t key, xcb_atom_t type, u32 match = 0) {
        auto r = xcb_get_property_reply(c, xcb_get_property(c, false, window, key, type, 0, match ? 256 : 1), nullptr);
        u32 result = 0;
        if (r && r->type == type && r->format == 32) {
            auto values = static_cast<const u32*>(xcb_get_property_value(r));
            for (u32 i = 0; i < r->value_len; ++i)
                if (!match || values[i] == match) result = values[i];
        }
        free(r);
        return result;
    }

    void finish(bool success = false) {
        if (in.requestor) {
            send(in.source, finished, in.window, success, success ? copy : 0);
            xcb_destroy_window(c, in.requestor);
        }
        in = {};
    }

    void depart() {
        if (out.target && !out.dropped) send(out.target, leave, out.owner, 0, 0, 0, 0, out.recipient);
        out.target = out.recipient = 0;
        out.accepted = out.waiting = out.pending = false;
    }

    void cancel() {
        depart();
        // Destroying the private owner releases only our own selection.
        if (out.owner) xcb_destroy_window(c, out.owner);
        out = {};
    }

    void lost(xcb_window_t window) {
        if (window == out.origin && !out.released) cancel();
    }

    void hide(xcb_window_t window) {
        lost(window);
        if (window == in.window) finish();
    }

    int timeout(int other) {
        auto now = Clock::now();
        if (in.source && now >= in.deadline) finish();
        if (out.released && now >= out.deadline) cancel();
        auto limit = [&](auto deadline) {
            int ms = int(std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count());
            if (other < 0 || ms < other) other = ms;
        };
        if (in.source) limit(in.deadline);
        if (out.released) limit(out.deadline);
        return other;
    }

    u64 cursor(xcb_window_t window, const DisplayPacket& p) {
        if (aware && p.count) {
            if (p.count > drag_limit) {
                cancel();
                return p.wp;
            }
            cancel();
            out.origin = window;
            out.data.assign(reinterpret_cast<const char*>(p.region), p.count);
        }
        return out.origin == window && out.outside ? out.accepted : p.wp;
    }

    void propose() {
        send(out.target, position, out.owner, 0, out.point, out.time, copy, out.recipient);
        out.waiting = true;
        out.pending = false;
    }

    void release() {
        if (out.waiting) return;
        if (!out.accepted) return cancel();
        send(out.target, drop, out.owner, 0, out.time, 0, 0, out.recipient);
        out.dropped = true;
    }

    // Walk the actual X stacking tree at the event point, including WM frames.
    // The grab's event window remains the source even over a foreign client.
    template<class Handles>
    u32 pointer(xcb_window_t window, xcb_generic_event_t* raw, const Handles& handles) {
        if (window != out.origin || out.released) return 0;
        auto type = raw->response_type & 127;
        if (type != XCB_MOTION_NOTIFY && type != XCB_BUTTON_RELEASE && type != XCB_ENTER_NOTIFY) return 0;
        auto& e = *reinterpret_cast<xcb_button_release_event_t*>(raw);
        bool up = type == XCB_BUTTON_RELEASE;
        if (up && e.detail != 1) return 0;
        xcb_window_t child = root, target = 0, recipient = 0;
        u32 version = 0;
        out.outside = true;
        for (unsigned depth = 0; child && depth < 32; ++depth) {
            if (handles.contains(child)) {
                out.outside = false;
                break;
            }
            if (child != root) {
                auto dest = property(child, proxy, XCB_ATOM_WINDOW);
                if (!dest || property(dest, proxy, XCB_ATOM_WINDOW) != dest) dest = child;
                version = property(dest, aware, XCB_ATOM_ATOM);
                if (version >= 3) {
                    target = child;
                    recipient = dest;
                    break;
                }
            }
            auto pos = xcb_translate_coordinates_reply(c, xcb_translate_coordinates(c, root, child, e.root_x, e.root_y), nullptr);
            child = pos ? pos->child : 0;
            free(pos);
        }
        u32 flags = out.outside ? DisplayPacket::DragSurface | DisplayPacket::DragOutside : 0;
        if (out.data.empty()) target = recipient = 0;
        bool changed = target != out.target || recipient != out.recipient;
        if (changed) {
            depart();
            if (target) {
                if (!out.owner) {
                    out.owner = helper();
                    xcb_change_property(c, XCB_PROP_MODE_REPLACE, out.owner, actions, XCB_ATOM_ATOM, 32, 1, &copy);
                    // GTK can request data with the original position/drop timestamp.
                    xcb_set_selection_owner(c, out.owner, selection, e.time);
                }
                out.target = target;
                out.recipient = recipient;
                out.version = std::min(version, 5u);
                send(target, enter, out.owner, out.version << 24, uri, 0, 0, recipient);
            }
        }
        if (target) {
            u32 point = (u32(u16(e.root_x)) << 16) | u16(e.root_y);
            bool moved = changed || point != out.point;
            out.point = point;
            out.time = e.time;
            if (moved) {
                if (out.waiting) out.pending = true;
                else propose();
            }
        }
        if (up) {
            out.released = true;
            out.deadline = Clock::now() + std::chrono::seconds(10);
            release();
        }
        return flags;
    }

    void serve(const xcb_selection_request_event_t& r) {
        xcb_selection_notify_event_t n{};
        n.response_type = XCB_SELECTION_NOTIFY;
        n.requestor = r.requestor;
        n.time = r.time;
        n.selection = selection;
        n.target = r.target;
        auto key = r.property ? r.property : r.target;
        if (r.target == targets) {
            u32 list[] = {targets, uri};
            xcb_change_property(c, XCB_PROP_MODE_REPLACE, r.requestor, key, XCB_ATOM_ATOM, 32, 2, list);
            n.property = key;
        } else if (r.target == uri) {
            xcb_change_property(c, XCB_PROP_MODE_REPLACE, r.requestor, key, uri, 8, out.data.size(), out.data.data());
            n.property = key;
        }
        char event[32]{};
        std::memcpy(event, &n, sizeof(n));
        xcb_send_event(c, false, r.requestor, 0, event);
    }

    template<class Window> void receive(const xcb_selection_notify_event_t& n, Window lookup) {
        auto w = lookup(in.window);
        if (!w || w->state.projection != in.projection || n.property != selection || n.target != uri) return finish();
        auto r = xcb_get_property_reply(c, xcb_get_property(c, true, in.requestor, selection, uri, 0,
                                                           (drag_limit + 3) / 4), nullptr);
        bool valid = r && r->type == uri && r->format == 8 && !r->bytes_after && r->value_len && r->value_len <= drag_limit;
        if (valid) {
            std::string_view data(static_cast<const char*>(xcb_get_property_value(r)), r->value_len);
            if (data.back() == '\0') data.remove_suffix(1);
            valid = !data.empty() && data.find('\0') == data.npos;
            if (valid) host_drop(w->state, w->dpi.sample(in.x), w->dpi.sample(in.y), data);
        }
        free(r);
        finish(valid);
    }

    template<class Window, class Cursor>
    bool event(xcb_generic_event_t* raw, Window lookup, Cursor update) {
        if (!aware) return false;
        switch (raw->response_type & 127) {
        case XCB_SELECTION_CLEAR: {
            auto& r = *reinterpret_cast<xcb_selection_clear_event_t*>(raw);
            if (r.selection != selection) return false;
            if (r.owner == out.owner) {
                auto origin = out.released ? 0 : out.origin;
                cancel();
                // Still classify the eventual button-up, but never reclaim ownership.
                out.origin = origin;
            }
            return true;
        }
        case XCB_SELECTION_REQUEST: {
            auto& r = *reinterpret_cast<xcb_selection_request_event_t*>(raw);
            if (r.selection != selection) return false;
            if (out.owner && r.owner == out.owner) serve(r);
            return true;
        }
        case XCB_SELECTION_NOTIFY: {
            auto& n = *reinterpret_cast<xcb_selection_notify_event_t*>(raw);
            if (n.selection != selection) return false;
            if (in.requestor && n.requestor == in.requestor) receive(n, lookup);
            return true;
        }
        case XCB_CLIENT_MESSAGE: break;
        default: return false;
        }
        auto& m = *reinterpret_cast<xcb_client_message_event_t*>(raw);
        auto d = m.data.data32;
        if (m.format != 32 || !d[0]) return false;
        if (out.owner && m.window == out.owner && d[0] == out.target) {
            if (m.type == finished && out.dropped) cancel();
            else if (m.type == status && out.waiting) {
                out.waiting = false;
                out.accepted = (d[1] & 1) && d[4] == copy;
                if (out.pending) propose();
                else if (out.released) release();
                else update(out.origin, out.accepted);
            }
            return true;
        }
        auto w = lookup(m.window);
        if (!w) return false;
        if (m.type == enter) {
            finish();
            in.source = d[0];
            in.window = m.window;
            in.projection = w->state.projection;
            in.offered = (d[1] >> 24) >= 3 && ((d[1] & 1) ? property(in.source, types, XCB_ATOM_ATOM, uri) != 0
                                                           : d[2] == uri || d[3] == uri || d[4] == uri);
            in.deadline = Clock::now() + std::chrono::seconds(60);
        } else if (m.window != in.window || d[0] != in.source || in.requestor) return false;
        else if (m.type == leave) finish();
        else if (m.type == position) {
            auto pos = xcb_translate_coordinates_reply(c, xcb_translate_coordinates(c, root, in.window,
                                                        i16(d[2] >> 16), i16(d[2])), nullptr);
            in.accepted = pos && pos->same_screen && in.offered && (d[4] == copy || property(in.source, actions, XCB_ATOM_ATOM, copy));
            if (in.accepted) {
                in.x = pos->dst_x;
                in.y = pos->dst_y;
            }
            free(pos);
            in.deadline = Clock::now() + std::chrono::seconds(60);
            send(in.source, status, in.window, 2 | in.accepted, 0, 0, in.accepted ? copy : 0);
        } else if (m.type == drop) {
            if (!in.accepted) {
                send(in.source, finished, in.window);
                finish();
            } else {
                in.requestor = helper();
                in.deadline = Clock::now() + std::chrono::seconds(5);
                xcb_convert_selection(c, in.requestor, selection, uri, selection, d[2]);
            }
        } else return false;
        return true;
    }
};
} // namespace
} // namespace nt
