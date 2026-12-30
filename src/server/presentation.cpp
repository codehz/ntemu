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
        stamp_cursor(s, msg);
        post_display_message(s, w->tid, msg);
    }
}

WindowReply Presentation::request(Server& srv, NtSession& s, Conn& conn, const WindowRequest& r) {
    if (r.op == WindowOp::Input) return input(srv, s, conn, r);
    if (r.op == WindowOp::Monitor) return monitor(s, r);
    if (r.op >= WindowOp::CreateCaret && r.op <= WindowOp::GetCaretBlink) return caret(s, conn, r);
    const auto hwnd = r.window.hwnd;
    WindowReply result;
    if (r.op == WindowOp::Ready || r.op == WindowOp::Display) {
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
    bool affects_input = r.op == WindowOp::Position || r.op == WindowOp::SetParent ||
                         (r.op == WindowOp::SetLong && (r.index == -16 || r.index == -8));
    auto before = affects_input ? s.windows.get(hwnd) : nullptr;
    bool was_disabled = before && (before->style & 0x08000000);
    // A moved or shrinking child leaves its old pixels on the shared surface.
    WindowInfo old;
    if (before && r.op == WindowOp::Position && !(r.flags & 8) && before->parent &&
        (before->style & 0x10000000) && (before->x != r.window.x || before->y != r.window.y ||
         before->width > r.window.width || before->height > r.window.height || !(r.window.style & 0x10000000))) {
        old.parent = before->parent;
        old.x = before->x;
        old.y = before->y;
        old.width = before->width;
        old.height = before->height;
    }
    result = s.windows.request(r, *s.user_table, conn.pid, conn.tid, conn.thread->desktop);
    if (!result.error && old.parent) expose_parent(s, old, result.window);
    if (!result.error && r.op == WindowOp::Destroy) forget_window_messages(s, conn.tid, hwnd);
    if (!result.error && (r.op == WindowOp::Position || r.op == WindowOp::SetText ||
                          r.op == WindowOp::SetLayered || r.op == WindowOp::SetRegion ||
                          r.op == WindowOp::SetParent || r.op == WindowOp::SetLong)) {
        if (affects_input) reconcile_input(srv, s, conn, hwnd, was_disabled);
        auto it = views.find(hwnd);
        if (it != views.end() && it->second.ready) update(srv, s, *s.windows.get(hwnd), it->second);
        if (r.op == WindowOp::Position && !(r.flags & 4) && it != views.end() && it->second.mapped) {
            DisplayPacket p{};
            p.kind = DisplayPacket::Stack;
            p.hwnd = hwnd;
            p.wp = r.value;
            send(srv, p);
        }
    }
    return result;
}

void Presentation::update(Server& srv, NtSession& s, const WindowInfo& w, View& v, bool from_host) {
    const bool visible = (w.style & 0x10000000) && w.parent != ~2ull && w.width > 0 && w.height > 0;
    // X11 may send the maximize state separately from the size. Even at
    // identical outer dimensions the frame and client now occupy new pixels.
    bool maximized = maximized_frame(w.style);
    bool resized = w.width != v.width || w.height != v.height || maximized != v.maximized;
    bool repaint = visible && (!v.visible || resized || v.render_dpi != w.dpi);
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
    if (!visible || !projectable(srv, s, w)) {
        if (v.mapped) {
            p.kind = DisplayPacket::Hide;
            send(srv, p);
            v.mapped = false;
        }
        return;
    }
    start(srv);
    if (socket < 0) return;
    p.kind = DisplayPacket::Show;
    p.owner = w.owner;
    // A dropdown can be owned by a child control with no host surface.
    while (auto owner = s.windows.get(p.owner)) {
        if (!owner->parent || owner->parent == ~2ull) break;
        p.owner = owner->parent;
    }
    p.x = w.x;
    p.y = w.y;
    p.width = w.width;
    p.height = w.height;
    p.style = w.style;
    p.exstyle = w.exstyle;
    p.frame_mode = mode;
    p.role = v.role;
    // COMCTL32 may create an ownerless tooltip. Wayland needs a parent
    // to place it as a popup rather than a new focusable toplevel. This is
    // a host relationship only; leave the guest's GW_OWNER unchanged.
    if (p.role == WindowRole::Tooltip && !p.owner && active != w.hwnd) {
        auto host = s.windows.get(active);
        if (host && host->tid == w.tid && !host->parent) p.owner = active;
    }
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
    if ((first || (menu && switched)) && v.fd >= 0) {
        p.kind = DisplayPacket::Pixels;
        p.x = p.y = 0;
        p.wp = w.width;
        p.lp = w.height;
        send(srv, p);
    }
}
}  // namespace nt::server
