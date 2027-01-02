#include "server_internal.hpp"
#include "dpi.hpp"

namespace nt::server {

WindowReply SessionUser::request(Conn& conn, const WindowRequest& r) {
    using enum WindowOp;
    if (r.op == Input) return display.input(srv, s, conn, r);
    if (r.op == Monitor) return display.monitor(s, r);
    if (r.op >= CreateCaret && r.op <= GetCaretBlink) return display.caret(s, conn, r);
    if (r.op == Ready || r.op == Display) return display.host_request(srv, s, conn, r);

    WindowChanges changes;
    auto result = s.windows.request(r, *s.user_table, conn.pid, conn.tid, conn.thread->desktop, &changes);
    if (result.error) return result;
    if (changes.created) ensure_window_queue(s, conn.tid);
    if (changes.exposed.parent) expose_parent(s, changes.exposed, result.window);
    for (auto [hwnd, tid] : changes.destroyed) {
        forget_window_messages(s, tid, hwnd);
        display.remove_view(srv, s, hwnd);
    }
    const auto& w = result.window;
    for (auto [hwnd, tid] : changes.cancel_paint) clear_window_paint(s, tid, hwnd);
    if (r.op == SetDarkCaption && (w.style & 0x10000000))
        display.post(s, w.hwnd, 0x85, 1); // WM_NCPAINT only on a change
    bool input = changes.position || changes.parent || changes.visibility || changes.style;
    if (input) display.reconcile_input(srv, s, conn, w.hwnd, changes.was_disabled);
    if (input || changes.appearance) {
        auto it = display.views.find(w.hwnd);
        if (it == display.views.end() || !it->second.ready) return result;
        // Moving a visible child out of a hidden subtree exposes it even
        // if its own WS_VISIBLE bit and dimensions never changed.
        if (r.op == SetParent && changes.parent && s.windows.paint_root(w)) it->second.visible = false;
        display.update(srv, s, w, it->second);
        if (changes.stack && it->second.mapped) {
            DisplayPacket p{};
            p.kind = DisplayPacket::Stack;
            p.hwnd = w.hwnd;
            p.wp = r.value;
            display.send(srv, p);
        }
    }
    return result;
}

void SessionUser::scale(const WindowInfo& w, u32 dpi, u32 monitor, bool reproject) {
    const u32 old = w.dpi;
    auto order = s.windows.set_dpi(*s.user_table, w.hwnd, dpi, monitor);
    auto& view = display.views.at(w.hwnd);
    if (old == dpi) {
        if (!reproject) return;
        display.update(srv, s, w, view);
        if (view.fd >= 0) {
            DisplayPacket pixels{};
            pixels.kind = DisplayPacket::Pixels;
            pixels.hwnd = w.hwnd;
            pixels.width = pixels.wp = w.width;
            pixels.height = pixels.lp = w.height;
            display.send(srv, pixels);
        }
        return;
    }
    // set_dpi may have reflowed the menu bar; update() reposts WM_SIZE
    // from the published geometry, so do not post a duplicate here.
    auto current = s.windows.get(w.hwnd);
    // PMv2 BEFOREPARENT bottom-up, AFTERPARENT top-down.
    bool v2 = w.dpi_context == dpi_monitor_v2;
    if (v2) for (size_t i = order.size(); i > 1; --i) display.post(s, order[i - 1], 0x2e2);
    display.post(s, w.hwnd, 0x2e0, dpi | (dpi << 16), old);
    if (v2) for (size_t i = 1; i < order.size(); ++i) display.post(s, order[i], 0x2e3);
    if (current) display.update(srv, s, *current, view, true);
    else display.update(srv, s, w, view, true);
}

}  // namespace nt::server
