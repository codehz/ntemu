#pragma once
#include "display.hpp"
#include <xcb/xcb.h>
#ifdef HAVE_XCB_XFIXES
#include <xcb/xfixes.h>
#endif
#include <chrono>
#include <iconv.h>

namespace nt {
namespace {
struct XClipboard {
    using Clock = std::chrono::steady_clock;
    xcb_connection_t* c;
    xcb_window_t root, window{}, owner{}, requestor{};
    xcb_atom_t selection{}, utf8{}, targets{}, incr{};
    u8 fixes{};
    u64 revision{};
    Clock::time_point next{}, deadline{};
    std::u16string buffer;
    std::string published, incoming, previous;
    bool incremental{}, imported{};

    xcb_window_t create() {
        auto id = xcb_generate_id(c);
        u32 mask = XCB_EVENT_MASK_PROPERTY_CHANGE;
        xcb_create_window(c, 0, id, root, 0, 0, 1, 1, 0, XCB_WINDOW_CLASS_INPUT_ONLY,
                          XCB_COPY_FROM_PARENT, XCB_CW_EVENT_MASK, &mask);
        return id;
    }

    template<class Atom> XClipboard(xcb_connection_t* connection, xcb_window_t root_window, Atom atom)
        : c(connection), root(root_window) {
        if (!clipboard_enabled()) return;
        selection = atom("CLIPBOARD");
        utf8 = atom("UTF8_STRING");
        targets = atom("TARGETS");
        incr = atom("INCR");
        if (!selection || !utf8 || !targets || !incr) return;
        window = create();
#ifdef HAVE_XCB_XFIXES
        auto ext = xcb_get_extension_data(c, &xcb_xfixes_id);
        if (ext && ext->present) {
            auto version = xcb_xfixes_query_version_reply(c, xcb_xfixes_query_version(c, 2, 0), nullptr);
            if (version && version->major_version >= 2) {
                fixes = ext->first_event + XCB_XFIXES_SELECTION_NOTIFY;
                xcb_xfixes_select_selection_input(c, window, selection,
                    XCB_XFIXES_SELECTION_EVENT_MASK_SET_SELECTION_OWNER |
                    XCB_XFIXES_SELECTION_EVENT_MASK_SELECTION_WINDOW_DESTROY |
                    XCB_XFIXES_SELECTION_EVENT_MASK_SELECTION_CLIENT_CLOSE);
            }
            free(version);
        }
#endif
        DisplayPacket ready{};
        ready.kind = DisplayPacket::Clipboard;
        ready.flags = 1;
        ready.owner = current();
        display_send(ready);
        refresh();
    }

    xcb_window_t current() {
        auto r = xcb_get_selection_owner_reply(c, xcb_get_selection_owner(c, selection), nullptr);
        auto result = r ? r->owner : 0;
        free(r);
        return result;
    }

    void cancel() {
        if (requestor) xcb_destroy_window(c, requestor);
        requestor = 0;
        incremental = false;
        incoming.clear();
    }

    void refresh() {
        cancel();
        auto old = owner;
        owner = current();
        if (owner == window) return;
        published.clear();
        if (!owner) {
            if (old) clipboard_send({}, revision, display_send);
            imported = false;
            return;
        }
        // A fresh requestor isolates delayed replies from previous owners.
        requestor = create();
        deadline = Clock::now() + std::chrono::seconds(3);
        xcb_convert_selection(c, requestor, selection, utf8, selection, XCB_CURRENT_TIME);
    }

    void tick() {
        if (!window) return;
        auto now = Clock::now();
        if (requestor && now >= deadline) finish(false);
        // Core X has no notification when another client reuses its own XID.
        if (!fixes && !requestor && now >= next) {
            next = now + std::chrono::milliseconds(750);
            refresh();
        }
    }

    int timeout() const {
        if (!window || (!requestor && fixes)) return -1;
        auto now = Clock::now();
        auto when = requestor ? deadline : next;
        return std::max(0, int(std::chrono::ceil<std::chrono::milliseconds>(when - now).count()));
    }

    template<class T> static bool convert(const char* to, const char* from, const void* data,
                                           size_t bytes, std::basic_string<T>& out) {
        auto cd = iconv_open(to, from);
        if (cd == (iconv_t)-1) return false;
        out.resize(std::min(bytes, clipboard_limit) * (sizeof(T) == 1 ? 3 : 1));
        auto src = static_cast<char*>(const_cast<void*>(data));
        auto dst = reinterpret_cast<char*>(out.data());
        size_t left = out.size() * sizeof(T);
        bool ok = iconv(cd, &src, &bytes, &dst, &left) != size_t(-1);
        iconv_close(cd);
        out.resize(ok ? out.size() - left / sizeof(T) : 0);
        return ok;
    }

    void receive(const DisplayPacket& p) {
        if (!window || !clipboard_receive(p, buffer)) return;
        cancel();
        revision = p.revision;
        imported = false;
        if (buffer.empty() || !convert("UTF-8", "UTF-16LE", buffer.data(),
                                        (buffer.size() - 1) * 2, published)) {
            published.clear();
            if (current() == window) xcb_set_selection_owner(c, XCB_NONE, selection, XCB_CURRENT_TIME);
            owner = 0;
            return;
        }
        owner = window;
        xcb_set_selection_owner(c, window, selection, XCB_CURRENT_TIME);
    }

    void serve(const xcb_selection_request_event_t& r) {
        xcb_selection_notify_event_t reply{};
        reply.response_type = XCB_SELECTION_NOTIFY;
        reply.requestor = r.requestor;
        reply.selection = r.selection;
        reply.target = r.target;
        reply.time = r.time;
        auto prop = r.property ? r.property : r.target;
        if (owner == window && r.target == targets) {
            xcb_atom_t list[]{targets, utf8};
            xcb_change_property(c, XCB_PROP_MODE_REPLACE, r.requestor, prop, XCB_ATOM_ATOM, 32, 2, list);
            reply.property = prop;
        } else if (owner == window && r.target == utf8) {
            xcb_change_property(c, XCB_PROP_MODE_REPLACE, r.requestor, prop, utf8, 8,
                                published.size(), published.data());
            reply.property = prop;
        }
        // SendEvent always reads 32 bytes, including protocol padding.
        char event[32]{};
        std::memcpy(event, &reply, sizeof(reply));
        xcb_send_event(c, false, r.requestor, 0, event);
    }

    void finish(bool valid) {
        if (current() != owner) return refresh();
        if (valid && !incoming.empty() && !incoming.back()) incoming.pop_back();
        if (valid && imported && incoming == previous) return cancel();
        std::u16string text;
        if (valid && incoming.find('\0') == std::string::npos &&
            convert("UTF-16LE", "UTF-8", incoming.data(), incoming.size(), text) &&
            text.size() < clipboard_limit) {
            text.push_back(0);
            previous = std::move(incoming);
            imported = true;
        } else {
            text.clear();
            imported = false;
        }
        clipboard_send(text, revision, display_send);
        cancel();
    }

    void property() {
        auto cookie = xcb_get_property(c, true, requestor, selection, XCB_ATOM_ANY, 0,
                                       (clipboard_limit * 3 + 3) / 4);
        auto r = xcb_get_property_reply(c, cookie, nullptr);
        if (!r) return finish(false);
        if (!incremental && r->type == incr && r->format == 32 && r->value_len == 1) {
            incremental = true;
            free(r);
            return;
        }
        auto length = xcb_get_property_value_length(r);
        bool valid = r->type == utf8 && r->format == 8 && !r->bytes_after &&
                     incoming.size() + length <= clipboard_limit * 3;
        if (valid) incoming.append(static_cast<char*>(xcb_get_property_value(r)), length);
        free(r);
        if (!valid || !incremental || !length) finish(valid);
    }

    bool event(xcb_generic_event_t* e) {
        if (!window) return false;
        auto type = e->response_type & 127;
#ifdef HAVE_XCB_XFIXES
        if (fixes && type == fixes) {
            auto& r = *reinterpret_cast<xcb_xfixes_selection_notify_event_t*>(e);
            if (r.selection == selection && r.window == window && r.owner != window) refresh();
            return true;
        }
#endif
        if (type == XCB_SELECTION_REQUEST) {
            auto& r = *reinterpret_cast<xcb_selection_request_event_t*>(e);
            if (r.owner == window && r.selection == selection) serve(r);
            return true;
        }
        if (type == XCB_SELECTION_CLEAR) {
            if (!fixes) refresh();
            return true;
        }
        if (type == XCB_SELECTION_NOTIFY) {
            auto& r = *reinterpret_cast<xcb_selection_notify_event_t*>(e);
            if (requestor && r.requestor == requestor && r.selection == selection && r.target == utf8) {
                if (r.property == selection) property();
                else finish(false);
            }
            return true;
        }
        if (type == XCB_PROPERTY_NOTIFY && incremental) {
            auto& r = *reinterpret_cast<xcb_property_notify_event_t*>(e);
            if (r.window == requestor && r.atom == selection && r.state == XCB_PROPERTY_NEW_VALUE) {
                property();
                return true;
            }
        }
        return false;
    }
};
} // namespace
} // namespace nt
