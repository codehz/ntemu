#include "server_internal.hpp"
#include "nt_clock.hpp"
#include "dpi.hpp"
#include "frame_geometry.hpp"
#include "keyboard.hpp"
#include <algorithm>
#include <cstring>

namespace nt::server {
u32 input_tick() {
    // Match KUSER_SHARED_DATA's whole 15.625 ms ticks and GetTickCount multiplier.
    return static_cast<u32>((interrupt_time_100ns() / 156250) * 125 / 8);
}

namespace {
u32 scale_dpi(u32 scale) {
    return scale ? std::clamp<u64>((u64(scale) * 96 + 60) / 120, 1, 65535) : 96;
}

u64 root(const WindowStore& windows, u64 hwnd) {
    while (auto* w = windows.get(hwnd)) {
        if (!w->parent) return hwnd;
        hwnd = w->parent;
    }
    return 0;
}

// A modal popup owns its input independently of the disabled owner.
// Only WS_CHILD descendants inherit the input restriction.
bool enabled(const WindowStore& windows, u64 hwnd, bool for_capture = false) {
    while (auto* w = windows.get(hwnd)) {
        if (w->style & 0x08000000) return false;
        if (w->parent == ~2ull) return for_capture; // HWND_MESSAGE
        if (!w->parent) return true;
        hwnd = w->parent;
    }
    return false;
}

u32 point(i64 x, i64 y) {
    return u16(x) | (u32(u16(y)) << 16);
}

// The shared WND already contains the accumulated ancestor client offsets.
// Descend in Z order, stopping at the first non-client frame.
int mouse_target(NtSession& session, const WindowInfo*& target, i32 x, i32 y) {
    auto mode = session.user_table->frame_mode();
    int hit = frame_hit_test(*target, x, y, window_frame(*target, mode));
    while (hit == 1) {
        WindowRequest req{WindowOp::Children};
        req.window.hwnd = target->hwnd;
        auto children = session.windows.request(req, *session.user_table, target->pid, target->tid,
                                                session.input_desktop);
        const auto* parent = target;
        for (auto hwnd : children.handles) {
            auto* child = session.windows.get(hwnd);
            if ((child->style & 0x18000000) != 0x10000000 || (child->exstyle & 0x20)) continue;
            // Button's BS_GROUPBOX returns HTTRANSPARENT. Its contents are
            // later siblings in dialog order, not children of the frame.
            if (child->atom == 0xc000 && (child->style & 0xf) == 7) continue;
            // Plain Static labels also return HTTRANSPARENT. A label can
            // extend into an Edit's text area; SS_NOTIFY opts into clicks.
            if (child->atom == 0xc002 && !(child->style & 0x100)) continue;
            auto rect = session.user_table->screen_rect(hwnd);
            if (x < rect.left || x >= rect.right || y < rect.top || y >= rect.bottom) continue;
            target = child;
            hit = frame_hit_test(*child, i32(i64(x) - rect.left + child->x),
                                 i32(i64(y) - rect.top + child->y), window_frame(*child, mode));
            break;
        }
        if (target == parent) break;
    }
    return hit;
}
}  // namespace

void Presentation::set_active(NtSession& session, u64 hwnd) {
    if (active != hwnd) {
        if (active) post(session, active, 0x86, 0);
        if (hwnd) post(session, hwnd, 0x86, 1);
    }
    active = hwnd;
    session.user_table->set_foreground(session.windows.on_desktop(hwnd, session.input_desktop) ? hwnd : 0);
}

void Presentation::reconcile_input(Server& srv, NtSession& s, Conn& conn, u64 hwnd, bool was_disabled) {
    auto& windows = s.windows;
    bool disabled = windows.get(hwnd)->style & 0x08000000;
    auto view = views.find(hwnd);
    if (view != views.end() && disabled != was_disabled) {
        auto& v = view->second;
        if (disabled) {
            v.saved_focus = root(windows, focus) == hwnd ? focus : 0;
            v.saved_active = active == hwnd;
        } else {
            // Do not steal focus back from an unrelated application.
            auto owned = [&](u64 target) {
                auto w = windows.get(root(windows, target));
                return !w || w->owner == hwnd || w->hwnd == hwnd;
            };
            if (v.saved_active && owned(active) && enabled(windows, hwnd) && active != hwnd) {
                if (active) post(s, active, 6, 0, hwnd);
                post(s, hwnd, 6, 1, active);
                set_active(s, hwnd);
            }
            if (v.saved_focus && owned(focus) && root(windows, v.saved_focus) == hwnd &&
                enabled(windows, v.saved_focus) && focus != v.saved_focus) {
                if (focus) post(s, focus, 8, v.saved_focus);
                post(s, v.saved_focus, 7, focus);
                focus = v.saved_focus;
            }
            v.saved_focus = 0;
            v.saved_active = false;
        }
    }
    if (focus && !enabled(windows, focus)) {
        post(s, focus, 8);
        focus = 0;
    }
    if (active && !enabled(windows, active)) {
        post(s, active, 6);
        set_active(s, 0);
    }
    if (capture && !enabled(windows, capture, true)) {
        WindowRequest release{WindowOp::Input};
        release.index = release.flags = 1;
        input(srv, s, conn, release);
    }
}

void Presentation::stamp_cursor(const NtSession& session, PostedMessage& msg) const {
    if (cursor_outside) {
        // GetMessagePos packs signed 16-bit coordinates. Until the next
        // enter, don't keep reporting the last point inside a guest window.
        msg.x = msg.y = INT16_MIN;
        return;
    }
    auto window = session.windows.get(msg.hwnd);
    auto dpi = window ? window->dpi : cursor_dpi;
    msg.x = monitor_edge(cursor_x, cursor_dpi, dpi);
    msg.y = monitor_edge(cursor_y, cursor_dpi, dpi);
}

// Bind the compositor hit to the dequeued event, not the latest packet:
// the pointer may already have moved when OLE calls WindowFromPoint.
void Presentation::record_pointer_target(const PostedMessage& msg) {
    if (msg.cookie == cursor_motion_cookie) return;
    if (!capture || msg.hwnd != capture || !ole_capture) return;
    drag_hit = {msg.cookie, msg.x, msg.y};
}

void Presentation::change_capture(Server& srv, NtSession& session, u64 next) {
    auto old = capture;
    capture = next;
    drag_hit = {};
    ole_capture = false;
    capture_menu_bar = false;
    session.user_table->set_capture(next);
    DisplayPacket p{};
    p.kind = DisplayPacket::Capture;
    // OLE captures to a message-only HWND. Keep that as the queue destination,
    // but grab the foreground surface of the same thread for host input.
    auto surface = root(session.windows, next);
    if (next && !surface) {
        auto owner = session.windows.get(next);
        for (auto candidate : {root(session.windows, focus), active}) {
            auto w = session.windows.get(candidate);
            if (w && w->tid == owner->tid && views.contains(candidate) && views.at(candidate).mapped) {
                surface = candidate;
                break;
            }
        }
    }
    if (surface && (!views.contains(surface) || !views.at(surface).mapped)) surface = 0;
    if (surface != capture_surface) {
        p.hwnd = surface ? surface : capture_surface;
        p.wp = surface != 0;
        send(srv, p);
        capture_surface = surface;
    }
    cursor_override = false;
    update_cursor(srv, session);
    if (old) post(session, old, 0x215, 0, next);
    if (old) check_leave(session);
}

void Presentation::cancel_menu(Server& srv, NtSession& session, u64 owner) {
    // The first popup holds capture, but its anchor has keyboard focus.
    // The notification HWND may be a hidden window on that thread.
    auto it = views.find(capture);
    if (owner && it != views.end() && it->second.menu_parent == owner)
        change_capture(srv, session, 0);
}

void Presentation::check_leave(NtSession& session) {
    if (!leave_target.hwnd || leave_target == pointer) return;
    // During a nonclient drag the owner receives client moves, not new
    // WM_NCMOUSEMOVEs that could restore hover. Keep its leave armed until
    // capture ends, but retain the real hit for release and drag snap-back.
    if (leave_target.nonclient && leave_target.hwnd == capture) return;
    post(session, leave_target.hwnd, leave_target.nonclient ? 0x2a2 : 0x2a3);
    leave_target = {};
}

void Presentation::update_cursor(Server& srv, NtSession& session) {
    cursor_deadline = Clock::time_point::max();
    // A queue can change its cursor before it has a window. Only the queue
    // under the pointer (or holding capture) controls the visible cursor.
    auto target = session.windows.get(capture ? capture : pointer.hwnd);
    if (!target) return;
    auto hwnd = capture ? capture_surface : root(session.windows, target->hwnd);
    auto view = views.find(hwnd);
    if (view == views.end() || !view->second.mapped) return;
    auto& cursor = session.cursor(target->tid);
    auto image = cursor.show_count < 0 ? nullptr : cursor.bitmap;
    if (cursor.animation && cursor.show_count >= 0) {
        // Resolve from the original epoch, not the previous wake. A late
        // host skips missed frames without drifting or replaying a backlog.
        using Jiffies = std::chrono::duration<i64, std::ratio<1, 60>>;
        auto now = Clock::now();
        auto elapsed = now - cursor.animation_start;
        auto whole = std::chrono::duration_cast<Jiffies>(elapsed);
        u64 ticks = whole.count();
        const auto& steps = cursor.animation->steps;
        u64 phase = ticks % steps.back().end;
        auto step = std::upper_bound(steps.begin(), steps.end(), phase,
            [](u64 tick, const auto& s) { return tick < s.end; });
        image = step->image;
        if (steps.size() > 1) {
            // Convert only the remaining part of this step; cumulative
            // DWORD rates can exceed the steady clock's nanosecond range.
            auto fraction = elapsed - std::chrono::duration_cast<Clock::duration>(whole);
            cursor_deadline = now - fraction + std::chrono::ceil<Clock::duration>(Jiffies(step->end - phase));
        }
    }
    u32 shape = cursor.show_count < 0 ? 0 : cursor.shape;
    CursorProjection next{view->second.projection, shape, capture || cursor_override || (!shape && !image),
                          image ? image->serial : 0, image ? view->second.render_dpi : 0};
    if (shown_cursor == next) return;
    shown_cursor = next;
    DisplayPacket p{};
    p.kind = DisplayPacket::Cursor;
    p.hwnd = hwnd;
    p.wp = shape;
    p.flags = next.override_edges;
    if (image) {
        p.flags |= DisplayPacket::BitmapCursor;
        p.wp = image->serial;
        if (cursor.animation) p.lp = cursor.animation->serial;
        p.width = image->width;
        p.height = image->height;
        p.x = image->x;
        p.y = image->y;
    }
    send(srv, p, std::move(image));
}

void Presentation::point_at(Server& srv, NtSession& session, u64 hwnd, int hit) {
    PointerTarget next{hit ? hwnd : 0, hit > 1};
    if (pointer != next || cursor_hit != hit) {
        pointer = next;
        cursor_hit = hit;
        cursor_override = false;
        update_cursor(srv, session);
    }
    check_leave(session);
}

WindowReply Presentation::track_mouse(NtSession& session, Conn& conn, const WindowRequest& req) {
    constexpr u32 leave = 2, nonclient = 0x10, query = 0x40000000, cancel = 0x80000000;
    WindowReply reply;
    if (req.value & query) {
        auto* w = session.windows.get(leave_target.hwnd);
        if (w && w->tid == conn.tid) {
            reply.window.hwnd = leave_target.hwnd;
            reply.value = leave | (leave_target.nonclient ? nonclient : 0);
        }
        return reply;
    }
    const auto hwnd = req.window.hwnd;
    auto* w = session.windows.get(hwnd);
    if (!w || !session.windows.on_desktop(hwnd, conn.thread->desktop)) reply.error = 1400;
    else if (w->tid != conn.tid) reply.error = 5;
    else if (req.value & leave) {
        PointerTarget target{hwnd, bool(req.value & nonclient)};
        if (req.value & cancel) {
            if (leave_target == target) leave_target = {};
        } else if (target == pointer || target == leave_target) {
            leave_target = target;
        } else {
            // A queued move can reach the control after the pointer has already left.
            post(session, hwnd, target.nonclient ? 0x2a2 : 0x2a3);
        }
    } else reply.error = 50; // Timed TME_HOVER is not supported.
    return reply;
}

WindowReply Presentation::input(Server& srv, NtSession& session, Conn& conn, const WindowRequest& req) {
    WindowReply reply;
    if (req.index >= ClipOpen) return clip(session, conn, req);
    if (req.index == 3 && req.flags == 3) {
        auto owner = session.windows.get(capture);
        if (!owner || owner->tid != conn.tid || capture != req.value || req.name.size() > drag_limit ||
            (!req.name.empty() && !host_drag_enabled())) return reply;
        auto origin = root(session.windows, req.window.hwnd);
        auto source = session.windows.get(origin);
        if (!source || source->tid != conn.tid || !views.contains(origin) || !views.at(origin).mapped) return reply;
        if (capture_surface != origin || click.hwnd != req.window.hwnd || !(keys[1] & 128)) return reply;
        DisplayPacket cursor{};
        cursor.kind = DisplayPacket::DragCursor;
        // A Wayland drag surface also carries pointer events between guest
        // windows. It does not imply permission to offer files to the host.
        if (!req.name.empty()) {
            auto uris = narrow(req.name);
            if (uris.size() > drag_limit) return reply;
            cursor.count = uris.size();
            std::memcpy(cursor.region, uris.data(), cursor.count);
        }
        cursor.hwnd = capture_surface;
        send(srv, cursor);
        reply.value = 1;
        return reply;
    }
    const bool set = req.flags == 1;
    if (req.index >= 0 && req.index <= 2) {
        const auto old = req.index == 0 ? focus : req.index == 1 ? capture : active;
        const auto& desktop = conn.thread->desktop;
        if (session.windows.on_desktop(old, desktop)) reply.value = old;
        // A focus read also snapshots activation on the same desktop.
        if (!set && req.index == 0 && session.windows.on_desktop(active, desktop)) reply.window.hwnd = active;
        if (!set) return reply;
        auto next = req.window.hwnd;
        if (next && !session.windows.on_desktop(next, desktop)) {
            reply.error = 1400; // ERROR_INVALID_WINDOW_HANDLE
            return reply;
        }
        if (next && !enabled(session.windows, next, req.index == 1)) {
            reply.error = 87;
            return reply;
        }
        if (old == next) return reply;
        if (req.index == 1) {
            change_capture(srv, session, next);
            capture_menu_bar = req.value != 0;
            // A message-only helper has no surface of its own. Only OLE's
            // channel hook gets the real button-down origin and fine
            // pointer positions; every other helper keeps native semantics.
            if (next && click.message == 0x201 && click.hit == 1 && (keys[1] & 128) && capture_surface &&
                session.windows.get(next)->parent == ~2ull && root(session.windows, click.hwnd) == capture_surface &&
                session.windows.get(next)->class_name == u"CLIPBRDWNDCLASS") {
                reply.window.hwnd = click.hwnd;
                reply.value = 1;
                ole_capture = true;
            }
            return reply;
        }
        if (req.index == 0) {
            focus = next;
            // SetFocus dispatches same-thread notifications synchronously.
            auto remote = [&](u64 hwnd) {
                auto* w = session.windows.get(hwnd);
                return w && w->tid != conn.tid;
            };
            if (remote(old)) post(session, old, 8, next);
            if (remote(next)) post(session, next, 7, old);
        } else {
            set_active(session, next);
            cancel_menu(srv, session, old);
            if (old) post(session, old, 6, 0, next);
            if (next) post(session, next, 6, 1, old);
        }
    } else if (req.index == 3) {
        if (req.flags >= CursorGet && req.flags <= CursorShow) {
            auto& cursor = session.cursor(conn.tid);
            reply.value = cursor.handle;
            if (req.flags == CursorGet) return reply;
            auto owner = session.windows.get(capture ? capture : pointer.hwnd);
            bool current = owner && owner->tid == conn.tid;
            if (req.flags == CursorShow) {
                cursor.show_count += req.value ? 1 : -1;
                reply.value = u32(cursor.show_count);
            } else {
                auto handle = req.value;
                auto shape = handle ? session.user_table->cursor_shape(handle) : 0;
                auto image = handle && !shape ? session.user_table->cursor_bitmap(handle) : nullptr;
                auto animation = handle && !shape && !image ? session.user_table->cursor_animation(handle) : nullptr;
                if (handle && !shape && !image && !animation) {
                    reply.error = 1402; // ERROR_INVALID_CURSOR_HANDLE
                    return reply;
                }
                cursor.handle = handle;
                cursor.shape = shape;
                cursor.bitmap = std::move(image);
                // WM_SETCURSOR often selects the same cursor on every move.
                if (animation && cursor.animation != animation) cursor.animation_start = Clock::now();
                cursor.animation = std::move(animation);
                if (current) cursor_override = req.flags == CursorSet && pointer.nonclient;
            }
            if (current) update_cursor(srv, session);
            return reply;
        }
        if (req.flags == 4) return track_mouse(session, conn, req);
        if (set) {
            cursor_outside = false;
            cursor_dpi = req.window.dpi;
            cursor_x = req.window.x;
            cursor_y = req.window.y;
        }
        if (req.flags == 2 || set) { // WindowFromPoint and SetCursorPos ignore capture.
            if (conn.thread->desktop != session.input_desktop) return reply;
            // Zero means ordinary captured motion (including X11): hit-test
            // the desktop. Only DragSurface supplies a target or explicit miss.
            if (!set && drag_hit.target) {
                auto* held = session.windows.get(capture);
                if (held && held->tid == conn.tid &&
                    monitor_edge(drag_hit.x, held->dpi, req.window.dpi) == req.window.x &&
                    monitor_edge(drag_hit.y, held->dpi, req.window.dpi) == req.window.y) {
                    // A foreign surface obscures any guest HWND beneath it.
                    if (drag_hit.target != UINT64_MAX && session.windows.on_desktop(drag_hit.target, conn.thread->desktop))
                        reply.value = drag_hit.target;
                    return reply;
                }
            }
            int hit = 0;
            WindowRequest roots{WindowOp::Children};
            auto order = session.windows.request(roots, *session.user_table, conn.pid, conn.tid, conn.thread->desktop);
            for (auto hwnd : order.handles) {
                const auto* target = session.windows.get(hwnd);
                if ((target->style & 0x18000000) != 0x10000000 || (target->exstyle & 0x20)) continue;
                i32 x = monitor_edge(req.window.x, req.window.dpi, target->dpi);
                i32 y = monitor_edge(req.window.y, req.window.dpi, target->dpi);
                auto rect = session.user_table->screen_rect(hwnd);
                if (x < rect.left || y < rect.top || x >= rect.right || y >= rect.bottom) continue;
                hit = mouse_target(session, target, x, y);
                if (!hit) continue;
                reply.value = target->hwnd;
                break;
            }
            if (!set) return reply;
            point_at(srv, session, reply.value, hit);
            DisplayPacket p{};
            p.kind = DisplayPacket::Warp;
            p.hwnd = root(session.windows, active);
            auto view = views.find(p.hwnd);
            if (view != views.end() && view->second.mapped && session.windows.on_desktop(p.hwnd, conn.thread->desktop)) {
                p.x = monitor_edge(cursor_x, cursor_dpi, view->second.render_dpi);
                p.y = monitor_edge(cursor_y, cursor_dpi, view->second.render_dpi);
                send(srv, p);
            }
        }
        reply.window.x = monitor_edge(cursor_x, cursor_dpi, req.window.dpi);
        reply.window.y = monitor_edge(cursor_y, cursor_dpi, req.window.dpi);
    } else if (req.index == 4 && req.value < sizeof(keys)) {
        auto key = keys[req.value];
        reply.value = ((key & 0x80) << 8) | (key & 1);
    } else if (req.index == 5) {
        if (set && req.window.title.size() == sizeof(keys) / sizeof(char16_t)) {
            std::memcpy(keys, req.window.title.data(), sizeof(keys));
            for (u32 i = 0; i < 3; ++i)
                keys[16 + i] |= (keys[0xa0 + i * 2] | keys[0xa1 + i * 2]) & 128;
            session.user_table->invalidate_keys();
        }
        reply.window.title.resize(sizeof(keys) / sizeof(char16_t));
        std::memcpy(reply.window.title.data(), keys, sizeof(keys));
    } else reply.error = 87;
    return reply;
}

WindowReply Presentation::monitor(NtSession& session, const WindowRequest& req) {
    WindowReply reply;
    auto hwnd = req.window.hwnd;
    auto selected = outputs.end();
    if (hwnd) {
        auto top = root(session.windows, hwnd);
        if (!top) {
            reply.error = 1400;
            return reply;
        }
        auto binding = output_for.find(top);
        if (binding != output_for.end()) selected = outputs.find(binding->second);
        if (selected == outputs.end()) selected = outputs.begin();
    } else if (req.flags >= UserShared::monitor_limit || (req.flags && req.flags >= outputs.size())) {
        reply.error = 1461; // ERROR_INVALID_MONITOR_HANDLE
        return reply;
    } else selected = std::next(outputs.begin(), req.flags);
    auto& w = reply.window;
    if (selected == outputs.end()) {
        w.width = 1920;
        w.height = 1080;
        if (!reply.value) reply.value = 96;
    } else {
        const auto& output = selected->second;
        w.x = output.x;
        w.y = output.y;
        w.width = output.width;
        w.height = output.height;
        if (!reply.value) reply.value = scale_dpi(output.scale);
    }
    return reply;
}

void Presentation::lost(Server& srv, NtSession& session, u64 hwnd) {
    if (pointer.hwnd == hwnd || (pointer.hwnd && root(session.windows, pointer.hwnd) == hwnd))
        point_at(srv, session, 0, 0);
    if (click.hwnd == hwnd) click = {};
    if (focus == hwnd) focus = 0;
    if (active == hwnd) set_active(session, 0);
    if (capture == hwnd || capture_surface == hwnd) change_capture(srv, session, 0);
    output_for.erase(hwnd);
}

void Presentation::event(Server& srv, NtSession& session, const DisplayPacket& p) {
    if (p.kind == DisplayPacket::Output) {
        if (p.width > 0 && p.height > 0) {
            host.mark_ready();
            auto& out = outputs[p.hwnd] = p;
            if (!(out.flags & DisplayPacket::DevicePixels)) out.scale = 120;
        } else {
            outputs.erase(p.hwnd);
            std::erase_if(output_for, [&](const auto& item) { return item.second == p.hwnd; });
        }
        u32 index = 0;
        for (const auto& [id, out] : outputs) {
            session.user_table->set_monitor(index++, out.x, out.y, out.width, out.height, scale_dpi(out.scale));
            if (index == UserShared::monitor_limit) break;
        }
        if (!index) session.user_table->set_monitor(0, 0, 0, 1920, 1080, 96);
        return;
    }
    auto* w = session.windows.get(p.hwnd);
    if (!w) return;
    if (p.kind == DisplayPacket::HostDrop) {
        if (!host_drag_enabled() || !p.count || p.count > drag_limit || !p.projection ||
            !session.windows.on_desktop(p.hwnd, session.input_desktop) || !enabled(session.windows, p.hwnd) ||
            p.x < 0 || p.y < 0 || p.x >= w->width || p.y >= w->height) return;
        i32 x = w->x + p.x, y = w->y + p.y;
        if (mouse_target(session, w, x, y) != 1) return;
        w = session.windows.drop_target(w->hwnd);
        if (!w) return;
        cursor_outside = false;
        cursor_x = x;
        cursor_y = y;
        cursor_dpi = w->dpi;
        std::string bytes(reinterpret_cast<const char*>(p.region), p.count);
        auto uris = widen(bytes);
        if (narrow(uris) != bytes) return;
        // WM_NULL wakes the target STA; only that thread can redeem the one-shot cookie.
        if (auto id = session.windows.queue_drop(w->hwnd, std::move(uris)))
            post_display_message(session, w->tid, {0, input_tick(), 0, 0, w->hwnd, id, x, y});
        return;
    }
    if (p.kind == DisplayPacket::Scale) {
        output_for[p.hwnd] = p.owner;
        auto output = outputs.find(p.owner);
        auto monitor = std::distance(outputs.begin(), output);
        const u32 old = w->dpi;
        const bool per_monitor = (w->dpi_context & 15) == 2;
        const u32 next = per_monitor && p.scale ? scale_dpi(p.scale) : old;
        SessionUser{srv, session, *this}.scale(*w, next, monitor, p.flags & DisplayPacket::Reproject);
        return;
    }
    if (p.kind == DisplayPacket::CaptureLost && capture_surface == p.hwnd && capture) {
        capture_surface = 0;
        change_capture(srv, session, 0);
        return;
    }
    if (p.kind != DisplayPacket::Message || !session.windows.on_desktop(p.hwnd, session.input_desktop)) return;
    auto msg = p.message;
    if ((msg == 7 || msg == 0x10 || (msg >= 0x100 && msg <= 0x20e)) && !enabled(session.windows, p.hwnd)) return;
    if (msg == 7) {
        if (active != p.hwnd) {
            cancel_menu(srv, session, active);
            if (active) post(session, active, 6, 0, p.hwnd);
            post(session, p.hwnd, 6, 1, active);
            set_active(session, p.hwnd);
        }
        if (root(session.windows, focus) != p.hwnd) {
            if (focus) post(session, focus, 8, p.hwnd);
            post(session, p.hwnd, 7, focus);
            focus = p.hwnd;
        }
        return;
    }
    if (msg == 8) {
        cancel_menu(srv, session, p.hwnd);
        if (root(session.windows, focus) == p.hwnd) {
            post(session, focus, 8);
            focus = 0;
        }
        if (active == p.hwnd) {
            post(session, active, 6);
            set_active(session, 0);
            for (auto& key : keys) key &= 1;
            session.user_table->invalidate_keys();
        }
        if (capture_surface == p.hwnd && capture) change_capture(srv, session, 0);
        return;
    }
    if (msg >= 0x100 && msg <= 0x109) {
        bool key_event = msg == 0x100 || msg == 0x101 || msg == 0x104 || msg == 0x105;
        if (key_event && p.wp < sizeof(keys)) {
            auto side = keyboard::sided(p.wp, (p.lp >> 16) & 0x1ff);
            auto& key = keys[side];
            if (msg & 1) key &= 1;
            else {
                if (!(key & 0x80) && (p.wp == 0x14 || p.wp == 0x90 || p.wp == 0x91)) key ^= 1;
                key |= 0x80;
            }
            if (side != p.wp) keys[p.wp] = (keys[side] | keys[side ^ 1]) & 128;
        }
        session.user_table->record_input(input_tick(), key_event);
        // Ctrl-up can arrive before the client reads Ctrl+S. Input has no
        // synchronous send cookie, so carry the modifiers in that slot.
        auto target = root(session.windows, focus) == p.hwnd ? focus : p.hwnd;
        u32 modifiers = 1 | ((keys[16] >> 7) << 2) | ((keys[17] >> 7) << 3) | ((keys[18] >> 7) << 4);
        for (u32 vk = 0xa0; vk <= 0xa5; ++vk)
            if (keys[vk] & 128) modifiers |= keyboard::modifier_bit(vk);
        PostedMessage key{msg, 0, p.wp, p.lp, target, modifiers};
        stamp_cursor(session, key);
        post_display_message(session, session.windows.get(target)->tid, key);
        return;
    }
    // X11 reports a root point even on leave. Wayland only reports the
    // surface being left, not the new location in compositor space.
    if (msg == 0x2a3 && !(p.flags & 1)) {
        cursor_outside = true;
    } else if ((msg >= 0x200 && msg <= 0x20e) || msg == 0x2a3) {
        cursor_outside = false;
        cursor_dpi = w->dpi;
        cursor_x = (p.flags & 1) ? p.root_x : i32(i64(w->x) + p.x);
        cursor_y = (p.flags & 1) ? p.root_y : i32(i64(w->y) + p.y);
    }
    if (msg == 0x2a3) {
        // Host surfaces contain a whole tree of guest HWNDs, not just the root.
        if (root(session.windows, pointer.hwnd) == p.hwnd) point_at(srv, session, 0, 0);
        return;
    }
    if (msg >= 0x200 && msg <= 0x20e) {
        // Motion and wheel packets also carry the current button mask.
        bool changed = false;
        auto button = [&](u32 vk, u32 mask) {
            u8 state = p.wp & mask ? 0x80 : 0;
            changed |= keys[vk] != state;
            keys[vk] = state;
        };
        button(1, 1);
        button(2, 2);
        button(4, 16);
        button(5, 32);
        button(6, 64);
        auto tick = input_tick();
        session.user_table->record_input(tick, changed);
        auto* held = session.windows.on_desktop(capture, session.input_desktop) ? session.windows.get(capture) : nullptr;
        if (p.flags & DisplayPacket::DragSurface) {
            if (!held || (msg != 0x200 && msg != 0x202)) return;
            // Wayland knows the actual top-level under the pointer. Never
            // re-hit-test against guessed desktop positions after enqueue.
            int hit = (p.flags & DisplayPacket::DragOutside) ? 0 : mouse_target(session, w, cursor_x, cursor_y);
            point_at(srv, session, hit ? w->hwnd : 0, hit);
            u64 target = hit ? w->hwnd : 0;
            auto rect = session.user_table->screen_rect(held->hwnd);
            auto frame = frame_insets(*held);
            PostedMessage drag{msg, tick, p.wp, 0, held->hwnd, target ? target : UINT64_MAX};
            stamp_cursor(session, drag);
            drag.lparam = point(i64(drag.x) - rect.left - frame.left, i64(drag.y) - rect.top - frame.top);
            post_display_message(session, held->tid, drag);
            return;
        }
        const bool down = msg == 0x201 || msg == 0x204 || msg == 0x207 || msg == 0x20b;
        if (down && held && held->atom == 32768) {
            // Keep the whole popup chain and its menu bar in the menu loop.
            // Otherwise queue WM_CAPTURECHANGED before the original press and
            // hit-test normally, even if release arrives before the loop exits.
            bool popup = w->atom == 32768 && w->tid == held->tid && w->owner == held->owner;
            bool bar = capture_menu_bar && w->hwnd == held->owner &&
                       frame_hit_test(*w, cursor_x, cursor_y, window_frame(*w, session.user_table->frame_mode())) == 5;
            if (!popup && !bar) {
                change_capture(srv, session, 0);
                held = nullptr;
            }
        }
        // Capture redirects delivery, not the physical client/nonclient boundary.
        int hit = mouse_target(session, w, cursor_x, cursor_y);
        point_at(srv, session, w->hwnd, hit);
        if (held) {
            w = held;
            hit = 1;
        }
        // Wheel messages follow the hovered child without changing keyboard focus.
        if (msg == 0x20a || msg == 0x20e) {
            post(session, w->hwnd, msg, p.wp, point(cursor_x, cursor_y));
            return;
        }
        // Match after hit testing: sibling controls share the host surface.
        // Only the second down becomes WM_*DBLCLK; both ups are unchanged.
        if (down) {
            u32 extra = msg == 0x20b ? (p.wp >> 16) & 0xffff : 0;
            if ((hit != 1 || (w->class_style & 8)) && click.hwnd == w->hwnd &&
                click.hit == hit && click.message == msg && click.button == extra &&
                session.user_table->within_double_click(tick - click.tick, i64(cursor_x) - click.x,
                                                        i64(cursor_y) - click.y)) {
                msg += 2;
                click = {};
            } else click = {w->hwnd, msg, extra, tick, hit, cursor_x, cursor_y};
        }
        if (hit == 1) {
            auto rect = session.user_table->screen_rect(w->hwnd);
            auto frame = frame_insets(*w);
            post(session, w->hwnd, msg, p.wp, point(i64(cursor_x) - rect.left - frame.left,
                                                    i64(cursor_y) - rect.top - frame.top));
        } else if (hit) {
            // WM_NC* counterparts preserve the high word for X buttons.
            post(session, w->hwnd, msg - 0x160, (p.wp & 0xffff0000) | hit, point(cursor_x, cursor_y));
        }
        return;
    }
    post(session, p.hwnd, msg, p.wp, p.lp);
}
}  // namespace nt::server
