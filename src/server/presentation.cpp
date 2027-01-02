#include "server_internal.hpp"
#include "frame_geometry.hpp"
#include <cctype>

namespace nt::server {
namespace {
// A desktop is a coordinate space, never a drawable. Only application
// toplevels on the interactive input desktop have host identities.
WindowRole role_of(const WindowInfo& w) {
    auto cls = upcase(w.class_name);
    if (cls == u"#32768") return WindowRole::Menu;
    if (cls == u"COMBOLBOX") return WindowRole::Combo;
    if (cls == u"TOOLTIPS_CLASS32") return WindowRole::Tooltip;
    if (cls == u"SYSDRAGIMAGE" && (w.exstyle & 0x80020) == 0x80020) return WindowRole::DragImage;
    if (cls == u"#32770") return WindowRole::Dialog;
    if (w.exstyle & 0x80) return WindowRole::Utility;
    return w.owner ? WindowRole::Dialog : WindowRole::Normal;
}
}

bool Presentation::projectable(Server& srv, NtSession& s, const WindowInfo& w) {
    return w.hwnd && !w.parent && s.id && s.id == srv.ss.sessions.active_console_id &&
           s.windows.on_desktop(w.hwnd, s.input_desktop);
}
void Presentation::post(NtSession& s, u64 hwnd, u32 message, u64 wp, u64 lp) {
    if (auto w = s.windows.get(hwnd)) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch());
        PostedMessage msg{message, u32(ms.count()), wp, lp, hwnd};
        if (!capture && (message == 0x200 || message == 0xa0)) msg.cookie = cursor_motion_cookie;
        stamp_cursor(s, msg);
        post_display_message(s, w->tid, msg);
    }
}

WindowReply Presentation::host_request(Server& srv, NtSession& s, Conn& conn, const WindowRequest& r) {
    const auto hwnd = r.window.hwnd;
    WindowReply result;
        auto w = s.windows.get(hwnd);
        if (!w || w->tid != conn.tid) result.error = 1400;
        else if (r.op == WindowOp::Ready) {
            auto& view = views[hwnd];
            view.ready = true;
            view.tid = conn.tid;
            update(srv, s, *w, view);
        } else if (views.contains(hwnd) && views.at(hwnd).mapped) {
            DisplayPacket p{};
            p.kind = r.flags == 1 ? DisplayPacket::Move : DisplayPacket::Resize;
            p.hwnd = hwnd;
            p.wp = r.value;
            send(srv, p);
            result.value = 1;
        }
        return result;
}

void Presentation::update(Server& srv, NtSession& s, const WindowInfo& w, View& v, bool from_host) {
    const bool visible = (w.style & 0x10000000) && w.parent != ~2ull && w.width > 0 && w.height > 0;
    // X11 may send the maximize state separately from the size. Even at
    // identical outer dimensions the frame and client now occupy new pixels.
    bool maximized = maximized_frame(w.style);
    bool resized = w.width != v.width || w.height != v.height || maximized != v.maximized;
    if (resized || !(w.exstyle & 0x80000) || w.layer_flags) v.layered_alpha = false;
    bool minimized = w.style & (1u << 29);
    bool repaint = visible && (!v.visible || resized || v.render_dpi != w.dpi || (v.minimized && !minimized));
    v.minimized = minimized;
    auto mode = window_frame(w, s.user_table->frame_mode());
    bool switched = mode != v.requested &&
                    (mode == FrameMode::Composited || v.requested == FrameMode::Composited);
    v.requested = mode;
    v.role = role_of(w);
    // A popup has no WM_NCPAINT. Reproject its existing themed pixels when
    // composition changes, without disturbing menu tracking or its owner.
    bool menu = v.role == WindowRole::Menu;
    if (!repaint && visible && switched && !menu) post(s, w.hwnd, 0x85, 1);
    if (repaint || !visible) v.resize_deadline = {};
    v.render_dpi = w.dpi;
    if (resized) {
        v.maximized = maximized;
        v.resizing = v.visible && visible && !w.parent;
        v.generation = 0;
        v.paints.clear();
        v.client_ready = v.painted = false;
        v.frame_ready = !frame_insets(w).top;
        if (v.fd >= 0) close(v.fd);
        v.fd = -1;
        v.width = w.width;
        v.height = w.height;
    }
    if (!visible && v.visible) {
        if (v.resizing) {
            if (v.fd >= 0) close(v.fd);
            v.fd = -1;
            v.paints.clear();
            v.resizing = false;
        }
        clear_window_paint(s, w.tid, w.hwnd);
        lost(srv, s, w.hwnd);
    }
    v.visible = visible;
    if (repaint) {
        auto f = frame_insets(w);
        if (f.top) post(s, w.hwnd, 0x85, 1);
        post(s, w.hwnd, 15, std::max(0, w.width - f.left - f.right), std::max(0, w.height - f.top - f.bottom));
    }
    DisplayPacket p{};
    p.hwnd = w.hwnd;
    // The Shell shows its transparent helper before supplying the bitmap.
    // Never map the unpainted rectangle, even for a single host frame.
    if (!visible || !projectable(srv, s, w) || (v.role == WindowRole::DragImage && !v.layered_alpha)) {
        if (v.mapped) {
            p.kind = DisplayPacket::Hide;
            send(srv, p);
            v.mapped = false;
        }
        return;
    }
    p.owner = w.owner;
    if (v.role == WindowRole::DragImage && !p.owner) {
        auto origin = s.windows.get(capture_surface);
        if (origin && origin->tid == w.tid && origin->hwnd != w.hwnd) p.owner = origin->hwnd;
    }
    // A dropdown can be owned by a child control with no host surface.
    while (auto owner = s.windows.get(p.owner)) {
        if (!owner->parent || owner->parent == ~2ull) break;
        p.owner = owner->parent;
    }
    // Shell menus can notify a hidden helper. Detached combo lists and
    // tooltips may have no owner at all. Anchor them to the active window
    // without changing GW_OWNER or the destination of menu commands.
    if (menu || v.role == WindowRole::Combo || v.role == WindowRole::Tooltip) {
        auto visible_root = [&](u64 hwnd) -> const WindowInfo* {
            auto host = s.windows.get(hwnd);
            if (!host || host->parent) return nullptr;
            auto it = views.find(hwnd);
            return it != views.end() && it->second.visible ? host : nullptr;
        };
        if (active != w.hwnd && !visible_root(p.owner)) {
            auto host = visible_root(active);
            if (host && host->tid == w.tid) p.owner = active;
        }
        // Headless menu tracking needs the same activation boundary.
        if (menu) v.menu_parent = p.owner;
    }
    start(srv);
    if (socket < 0) return;
    p.kind = DisplayPacket::Show;
    p.x = w.x;
    p.y = w.y;
    p.width = w.width;
    p.height = w.height;
    p.style = w.style;
    p.exstyle = w.exstyle;
    p.frame_mode = mode;
    p.role = v.role;
    p.layer_flags = w.layer_flags;
    p.color_key = w.color_key;
    p.alpha = w.alpha;
    p.shaped = w.shaped;
    p.count = w.region.size();
    std::copy(w.region.begin(), w.region.end(), p.region);
    if (from_host) p.flags |= 2;
    auto title = narrow(w.title);
    size_t n = std::min(title.size(), sizeof(p.title) - 1);
    while (n && (title[n] & 0xc0) == 0x80) --n;
    memcpy(p.title, title.data(), n);
    auto& path = srv.ss.procs.at(w.pid)->proc->image_path;
    auto name = narrow(path.substr(path.find_last_of(u"\\/") + 1));
    for (auto& ch : name) ch = std::isalnum((unsigned char)ch) ? std::tolower((unsigned char)ch) : '_';
    snprintf(p.app, sizeof(p.app), "org.ntemu.%s", name.c_str());
    bool first = !v.mapped;
    v.mapped = true;
    send(srv, p);
    if (first || shown_cursor.bitmap) update_cursor(srv, s);
    if ((first || (menu && switched)) && v.fd >= 0) {
        p.kind = DisplayPacket::Pixels;
        p.x = p.y = 0;
        p.wp = w.width;
        p.lp = w.height;
        send(srv, p);
    }
}
}  // namespace nt::server
