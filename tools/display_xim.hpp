#pragma once
#ifdef HAVE_XIM
#include "display_text.hpp"
#include "display_x11_dpi.hpp"
#include <functional>
#include <string>
#include <xcb-imdkit/encoding.h>
#include <xcb-imdkit/imclient.h>

namespace nt {
class Xim {
    xcb_xim_t* im{};
    xcb_xic_t ic{};
    xcb_window_t focus{};
    const DisplayPacket* target{}; // Stable XWindow state, detached before erase.
    const XDpi& dpi;
    bool ready{}, creating{}, stale{};
    u32 mask{};
    static Xim& self(void* data) { return *static_cast<Xim*>(data); }

    void position() {
        if (!ic) return;
        auto r = target->caret;
        if (r.bottom <= r.top) return;
        auto pixel = [&](i32 n) { return uint16_t(std::clamp<int>(dpi.host(n), -32768, 32767)); };
        xcb_im_xpoint_fr_t spot{pixel(r.left), pixel(r.bottom)};
        auto attrs = xcb_xim_create_nested_list(im, XCB_XIM_XNSpotLocation, &spot, nullptr);
        if (attrs.data) {
            xcb_xim_set_ic_values(im, ic, nullptr, nullptr, XCB_XIM_XNPreeditAttributes, &attrs, nullptr);
            std::free(attrs.data);
        }
    }

    static void created(xcb_xim_t* im, xcb_xic_t id, void* data) {
        auto& x = self(data);
        x.creating = false;
        if (x.stale || !x.ready || !x.focus) {
            if (id) xcb_xim_destroy_ic(im, id, nullptr, nullptr);
            x.create();
            return;
        }
        if (!id) return;
        if (!xcb_xim_set_ic_focus(im, id)) {
            xcb_xim_destroy_ic(im, id, nullptr, nullptr);
            return;
        }
        x.ic = id;
        x.position();
    }

    void create() {
        if (!ready || !focus || creating || ic) return;
        stale = false;
        mask = XCB_EVENT_MASK_KEY_PRESS | XCB_EVENT_MASK_KEY_RELEASE;
        u32 style = XCB_IM_PreeditPosition | XCB_IM_StatusNothing;
        creating = xcb_xim_create_ic(im, created, this, XCB_XIM_XNInputStyle, &style,
            XCB_XIM_XNClientWindow, &focus, XCB_XIM_XNFocusWindow, &focus, nullptr);
    }

    void commit(char* bytes, size_t length) {
        char* decoded = nullptr;
        if (xcb_xim_get_encoding(im) == XCB_XIM_COMPOUND_TEXT) {
            decoded = xcb_compound_text_to_utf8(bytes, length, &length);
            if (!decoded) return;
            bytes = decoded;
        }
        std::u16string text;
        bool ok = convert_text("UTF-16LE", "UTF-8", bytes, length, text);
        std::free(decoded);
        if (!ok) return;
        DisplayPacket p{};
        p.kind = DisplayPacket::Message;
        p.hwnd = target->hwnd;
        p.projection = target->projection;
        p.message = 0x102; // WM_CHAR, one message per UTF-16 code unit.
        p.lp = 1;
        for (auto unit : text) {
            p.wp = unit;
            display_send(p);
        }
    }

public:
    std::function<void(const DisplayPacket&, const xcb_key_press_event_t&)> unfiltered;

    Xim(xcb_connection_t* c, int screen, const XDpi& scale) : dpi(scale) {
        auto enabled = std::getenv("NTEMU_X11_XIM");
        if (!enabled || std::strcmp(enabled, "1")) return;
        // With no XMODIFIERS, imdkit enumerates XIM_SERVERS and checks selection owners.
        im = xcb_xim_create(c, screen, nullptr);
        if (!im) return;
        xcb_compound_text_init();
        xcb_xim_set_use_utf8_string(im, true);
        xcb_xim_set_use_compound_text(im, true);
        xcb_xim_im_callback callbacks{};
        callbacks.disconnected = [](xcb_xim_t*, void* data) {
            auto& x = self(data);
            x.ready = x.creating = false;
            x.ic = 0;
        };
        callbacks.set_event_mask = [](xcb_xim_t*, xcb_xic_t id, u32 forward, u32, void* data) {
            auto& x = self(data);
            if (!id || id == x.ic) x.mask = forward;
        };
        callbacks.forward_event = [](xcb_xim_t*, xcb_xic_t id, xcb_key_press_event_t* e, void* data) {
            auto& x = self(data);
            if (id && id == x.ic && e->event == x.focus) x.unfiltered(*x.target, *e);
        };
        callbacks.commit_string = [](xcb_xim_t*, xcb_xic_t id, u32 flags, char* s, u32 len, u32*, size_t, void* data) {
            auto& x = self(data);
            if (id && id == x.ic && (flags & XCB_XIM_LOOKUP_CHARS) && s && len) x.commit(s, len);
        };
        xcb_xim_set_im_callback(im, &callbacks, this);
        if (!xcb_xim_open(im, [](xcb_xim_t*, void* data) {
            auto& x = self(data);
            x.ready = true;
            x.create();
        }, true, this)) {
            xcb_xim_destroy(im);
            im = nullptr;
        }
    }
    Xim(const Xim&) = delete;
    Xim& operator=(const Xim&) = delete;
    ~Xim() {
        if (!im) return;
        ready = false;
        xcb_xim_close(im);
        xcb_xim_destroy(im);
    }

    bool filter(xcb_generic_event_t* event) { return im && xcb_xim_filter_event(im, event); }

    void leave(xcb_window_t window) {
        if (!focus || focus != window) return;
        focus = 0;
        target = nullptr;
        stale = creating; // Discard a late create reply even on refocus of the same XID.
        if (ic) {
            auto old = ic;
            ic = 0;
            xcb_xim_unset_ic_focus(im, old);
            xcb_xim_destroy_ic(im, old, nullptr, nullptr);
        }
    }
    void enter(xcb_window_t window, const DisplayPacket& win) {
        if (!im || focus == window) return;
        leave(focus);
        focus = window;
        target = &win;
        create();
    }
    void caret(xcb_window_t window, DisplayPacket& win, WindowRect r) {
        if (!im || (win.caret.left == r.left && win.caret.bottom == r.bottom && win.caret.top == r.top)) return;
        win.caret = r;
        if (window == focus) position();
    }
    bool forward(xcb_key_press_event_t e, bool down) {
        auto bit = down ? XCB_EVENT_MASK_KEY_PRESS : XCB_EVENT_MASK_KEY_RELEASE;
        return ic && e.event == focus && (mask & bit) && xcb_xim_forward_event(im, ic, &e);
    }
};
} // namespace nt
#endif
