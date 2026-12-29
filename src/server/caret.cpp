#include "server_internal.hpp"
#include "frame_geometry.hpp"

namespace nt::server {
WindowReply Presentation::caret(NtSession& s, Conn& conn, const WindowRequest& r) {
    using enum WindowOp;
    WindowReply out;
    auto hwnd = r.window.hwnd;
    auto it = carets.find(conn.tid);
    if (r.op == GetCaretBlink) return {.value = blink_ms, .handles = {}};
    if (r.op == SetCaretBlink) {
        blink_ms = u32(r.value);
    } else if (r.op == CreateCaret) {
        auto w = s.windows.get(hwnd);
        if (!w || w->tid != conn.tid) return {.error = 1400, .handles = {}};
        if (r.value > 1 || r.window.width < 0 || r.window.height < 0) return {.error = 87, .handles = {}};
        carets[conn.tid] = {hwnd, std::max(1, r.window.width), std::max(1, r.window.height),
                            0, 0, 1, r.value ? 0x808080u : 0xffffffu, Clock::now()};
    } else {
        if (it == carets.end() || (hwnd && it->second.hwnd != hwnd)) return {.error = 1400, .handles = {}};
        auto& c = it->second;
        switch (r.op) {
        case DestroyCaret: carets.erase(it); break;
        case ShowCaret:
            if (c.hidden && !--c.hidden) c.epoch = Clock::now();
            break;
        case HideCaret:
            if (c.hidden < INT32_MAX) ++c.hidden;
            break;
        case SetCaretPos:
            if (c.x == r.window.x && c.y == r.window.y) break;
            c.x = r.window.x;
            c.y = r.window.y;
            c.epoch = Clock::now();
            // Logical motion, including while EDIT temporarily hides the caret.
            s.notify_event(conn, 0x800b, c.hwnd, -8, 0); // EVENT_OBJECT_LOCATIONCHANGE, OBJID_CARET
            break;
        case GetCaretPos:
            out.window.x = c.x;
            out.window.y = c.y;
            break;
        default: return {.error = 87, .handles = {}};
        }
    }
    out.value = 1;
    return out;
}

void Presentation::collect_caret(Server& srv, NtSession& s, Clock::time_point& wake) {
    if (carets.empty() && !caret_view) return;
    u64 next = 0;
    WindowRect rect{};
    u32 mask = 0;
    std::erase_if(carets, [&](const auto& entry) { return !s.windows.get(entry.second.hwnd); });
    for (auto& [tid, c] : carets) {
        if (c.hidden || c.hwnd != focus) continue;
        // Clip in each ancestor's client coordinates before converting to
        // the top-level backing store. Never invert the guest DC itself.
        i64 l = c.x, t = c.y, r = l + c.width, b = t + c.height;
        for (auto w = s.windows.get(c.hwnd); w; w = s.windows.get(w->parent)) {
            if ((w->style & 0x30000000) != 0x10000000) break;
            auto f = frame_insets(*w);
            l = std::max<i64>(0, l) + f.left;
            t = std::max<i64>(0, t) + f.top;
            r = std::min<i64>(r + f.left, i64(w->width) - f.right);
            b = std::min<i64>(b + f.top, i64(w->height) - f.bottom);
            if (l >= r || t >= b) break;
            if (w->parent) {
                l += w->x; r += w->x;
                t += w->y; b += w->y;
                continue;
            }
            auto it = views.find(w->hwnd);
            if (it == views.end() || !it->second.mapped || it->second.fd < 0 || it->second.resizing) break;
            if (blink_ms && blink_ms != UINT32_MAX) {
                auto period = std::chrono::milliseconds(blink_ms);
                auto phase = (Clock::now() - c.epoch) / period;
                wake = std::min(wake, c.epoch + (phase + 1) * period);
                if (phase & 1) break;
            }
            next = w->hwnd;
            rect = {i32(l), i32(t), i32(r), i32(b)};
            mask = c.mask;
            break;
        }
    }
    if (next == caret_view && mask == caret_mask && !memcmp(&rect, &caret_rect, sizeof(rect))) return;
    auto damage = [&](u64 hwnd, WindowRect d) {
        auto it = views.find(hwnd);
        if (it == views.end() || !it->second.mapped || it->second.fd < 0 || it->second.resizing) return;
        DisplayPacket p{};
        p.kind = DisplayPacket::Pixels;
        p.hwnd = hwnd;
        p.width = it->second.width;
        p.height = it->second.height;
        p.x = d.left; p.y = d.top;
        p.wp = d.right - d.left; p.lp = d.bottom - d.top;
        send(srv, p);
    };
    auto old_view = caret_view;
    auto old_rect = caret_rect;
    caret_view = next;
    caret_rect = rect;
    caret_mask = mask;
    if (old_view) damage(old_view, old_rect);
    if (next) damage(next, rect);
}
}  // namespace nt::server
