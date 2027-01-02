#include "server_internal.hpp"
#include "frame_geometry.hpp"
#include "user_input.hpp"
#include "user_timers.hpp"

#include <deque>
#include <optional>

namespace nt::server {
namespace {
constexpr u32 quit = 0x12, posted = 0x8, all_posted = 0x100;
constexpr u32 post_bits = posted | all_posted;
constexpr u32 sent = 0x40;
u64 next_cookie = 0; // Only allocated on the server loop.
constexpr size_t queue_limit = 10000;
constexpr u32 paint = 0x0f, qs_paint = 0x20;
constexpr u32 timer = 0x113, systimer = 0x118, qs_timer = 0x10;

// USER32 filters NotifyWinEvent and IsWinEventHookInstalled by SERVERINFO
// category before entering win32k. Exact event ranges are checked on delivery.
u32 event_mask(u32 first, u32 last) {
    static constexpr struct { u32 first, bit; } groups[] = {
        {1,0x8000}, {4,1}, {8,0x8000}, {0x4001,2}, {0x4008,0x8000},
        {0x8005,4}, {0x8006,0x8000}, {0x800a,0x20}, {0x800b,0x40}, {0x800c,8},
        {0x800d,0x8000}, {0x800e,0x10}, {0x800f,0x8000}, {0x7fffff00,0x100},
        {0x80000004,0x200}, {0x80000008,0}
    };
    u32 mask = 0;
    for (size_t i = 0; i + 1 < std::size(groups) && groups[i].first <= last; ++i)
        if (first < groups[i+1].first) mask |= groups[i].bit;
    return mask;
}

struct DamageRect {
    i32 left, top, right, bottom;
    bool empty() const { return left >= right || top >= bottom; }
    DamageRect intersect(DamageRect b) const {
        return {std::max(left, b.left), std::max(top, b.top),
                std::min(right, b.right), std::min(bottom, b.bottom)};
    }
};

u64 pair32(i32 x, i32 y) { return u32(x) | (u64(u32(y)) << 32); }

// Keep disjoint pieces: validating the gap between two invalidations must
// not generate a third paint. PAINTSTRUCT receives their bounding box.
struct Damage {
    std::vector<DamageRect> pieces;
    bool erase = false, internal = false, frame = false;

    void subtract(DamageRect cut) {
        auto add = [&](DamageRect r) { if (!r.empty()) pieces.push_back(r); };
        for (size_t i = pieces.size(); i--;) {
            auto r = pieces[i], b = r.intersect(cut);
            if (b.empty()) continue;
            pieces[i] = pieces.back();
            pieces.pop_back();
            add({r.left, r.top, r.right, b.top});
            add({r.left, b.bottom, r.right, r.bottom});
            add({r.left, b.top, b.left, b.bottom});
            add({b.right, b.top, r.right, b.bottom});
        }
    }

    DamageRect bounds() const {
        if (pieces.empty()) return {};
        auto b = pieces.front();
        for (auto r : pieces) {
            b.left = std::min(b.left, r.left);
            b.top = std::min(b.top, r.top);
            b.right = std::max(b.right, r.right);
            b.bottom = std::max(b.bottom, r.bottom);
        }
        return b;
    }
};

// The queue carries two scalar machine words, not a captured USER buffer.
// WM_USER and above have application-defined marshalling.
bool needs_capture(u32 message, u64 wp) {
    switch (message) {
        case 0x001: case 0x00c: case 0x00d: case 0x01a: case 0x01b: case 0x024:
        case 0x02b: case 0x02c: case 0x02d: case 0x039: case 0x046: case 0x047:
        case 0x049: case 0x04a: case 0x04e: case 0x053: case 0x07c: case 0x07d:
        case 0x081: case 0x083: case 0x087: case 0x0b0: case 0x0b2: case 0x0b3:
        case 0x0b4: case 0x0c2: case 0x0c4: case 0x0cb: case 0x0e3: case 0x0e9:
        case 0x0ea: case 0x0eb: case 0x140: case 0x143: case 0x148: case 0x14a:
        case 0x14c: case 0x14d: case 0x152: case 0x158: case 0x164: case 0x180:
        case 0x181: case 0x189: case 0x18c: case 0x18f: case 0x191: case 0x192:
        case 0x196: case 0x198: case 0x1a2: case 0x213: case 0x214: case 0x216:
        case 0x220: case 0x229: case 0x22a: case 0x22b: case 0x22d: case 0x22e:
        case 0x22f: case 0x2e0: case 0x2e4: case 0x30c: case 0x30d: case 0x317:
            return true;
        case 0x219: return wp & 0x8000;
        default: return false;
    }
}

bool matches(u32 msg, u32 first, u32 last) {
    return msg == quit || (!first && !last) || (msg >= first && msg <= last);
}
}  // namespace

// The server serializes the empty check and arming. Only the owner can drain
// or rearm; its client waits on the borrowed event outside the server loop.
struct MessageQueue {
    QueueCursor cursor;
    // A send stays on both queues through callback completion. Weak links
    // let either thread exit even when sends form a cycle.
    struct Incoming {
        PostedMessage msg;
        std::weak_ptr<MessageQueue> sender;
        u32 delivery = 2;
    };
    struct Outgoing {
        std::weak_ptr<MessageQueue> receiver;
        std::optional<u64> result;
    };
    std::map<u64, Incoming> pending, active;
    std::map<u64, Outgoing> outgoing;
    u64 waiting = 0;
    Clock::time_point last_pump = Clock::now();
    std::deque<PostedMessage> messages;
    std::deque<PostedMessage> window_changes;
    std::deque<WinEvent> events;
    UserInput input;
    std::optional<PostedMessage> quitting;
    std::map<u64, Damage> dirty;
    UserTimers timers;
    u32 changed = 0, mask = 0, first = 0, last = 0;
    int event = -1;

    void wake() {
        ntsync::event_set(event);
        mask = 0;
        waiting = 0;
    }

    // Return the server-issued cookie. Only the sender can associate a
    // callback address and context with it.
    void complete(const Incoming& call, std::optional<u64> value) {
        auto sender = call.sender.lock();
        if (!sender) return;
        if (call.delivery == QueueReply::callback) {
            PostedMessage reply{};
            reply.cookie = call.msg.cookie;
            reply.wparam = value.value_or(0);
            sender->pending.emplace(++next_cookie, Incoming{reply, {}, QueueReply::callback_result});
            sender->changed |= sent;
            if (sender->mask & sent) sender->wake();
            return;
        }
        auto& out = sender->outgoing.at(call.msg.cookie);
        out.result = value;
        out.receiver.reset();
        if (sender->waiting == call.msg.cookie) sender->wake();
    }

    static void detach(u64 id, const Outgoing& call) {
        if (auto target = call.receiver.lock()) {
            target->pending.erase(id);
            target->active.erase(id);
            if (!target->has_sent()) target->changed &= ~sent;
        }
    }

    ~MessageQueue() {
        for (auto& [id, call] : outgoing) detach(id, call);
        for (auto calls : {&pending, &active}) {
            for (auto& [id, call] : *calls) complete(call, {});
        }
        if (event >= 0) ::close(event);
    }

    bool has_sent() const { return !pending.empty() || !window_changes.empty() || !events.empty(); }

    u32 present() const {
        return input.present() | (messages.empty() && !quitting ? 0 : post_bits) | (has_sent() ? sent : 0) |
               (dirty.empty() ? 0 : qs_paint) | (timers.ready() ? qs_timer : 0);
    }

    void validate(u64 hwnd) {
        dirty.erase(hwnd);
        if (dirty.empty()) changed &= ~qs_paint;
    }

    void redraw(u64 hwnd, DamageRect rect, u32 flags) {
        auto& d = dirty[hwnd];
        if ((flags & 0x9) && !rect.empty()) {
            d.subtract(rect);
            if (flags & 1) d.pieces.push_back(rect);
        }
        if ((flags & 0x401) == 0x401) d.frame = true; // RDW_INVALIDATE | RDW_FRAME
        if ((flags & 0x808) == 0x808) d.frame = false; // RDW_VALIDATE | RDW_NOFRAME
        if (flags & 2) d.internal = true;
        if (flags & 0x10) d.internal = false;
        if ((flags & 5) == 5 && !rect.empty()) d.erase = true;
        if (d.pieces.empty() || (flags & 0x20)) d.erase = false;
        if (d.pieces.empty() && !d.internal && !d.frame) return validate(hwnd);
        if (flags & 3) {
            changed |= qs_paint;
            if ((mask & qs_paint) && matches(paint, first, last)) wake();
        }
    }

    u32 take_sent(PostedMessage& msg, WinEvent& event) {
        changed &= ~sent;
        if (!window_changes.empty()) {
            msg = window_changes.front();
            window_changes.pop_front();
            return 2;
        }
        if (!events.empty()) {
            event = events.front();
            events.pop_front();
            return QueueReply::win_event;
        }
        if (pending.empty()) return 0;
        auto call = pending.extract(pending.begin());
        msg = call.mapped().msg;
        auto delivery = call.mapped().delivery;
        if (delivery != QueueReply::notify && delivery != QueueReply::callback_result)
            active.insert(std::move(call));
        return delivery;
    }

    void post(PostedMessage msg, bool synthetic, u32 category = post_bits) {
        msg.time = static_cast<u32>(interrupt_time_100ns() / 10000);
        if (synthetic) quitting = msg;
        else if (category & input_bits) {
            if (!input.post(msg, queue_limit)) return;
        } else messages.push_back(msg);
        changed |= category;
        if ((mask & category) && matches(msg.message, first, last)) wake();
    }

    bool arm(int dev, u32 bits, bool ready, u32 lo = 0, u32 hi = 0) {
        if (event < 0) event = ntsync::create_event(dev, true, false);
        if (event < 0) return false;
        waiting = 0;
        first = lo;
        last = hi;
        mask = ready ? 0 : bits;
        return (ready ? ntsync::event_set(event) : ntsync::event_reset(event)) == 0;
    }

    bool take(const QueueRequest& r, PostedMessage& msg, const WindowStore& windows, const auto& stamp) {
        auto accepts = [&](u64 hwnd) {
            if (!r.msg.hwnd) return true;
            if (r.msg.hwnd == UINT64_MAX) return !hwnd;
            while (hwnd) {
                if (hwnd == r.msg.hwnd) return true;
                auto w = windows.get(hwnd);
                if (!w) break;
                hwnd = w->parent;
            }
            return false;
        };
        auto remove = [&] {
            if (r.op != QueueOp::Get) return bool(r.flags & 1);
            // F10 can track a bar without a popup. A second press may also
            // already be queued before the first press opens the menu.
            if (!(r.flags & QueueRequest::menu_loop)) return true;
            auto id = msg.message;
            if (id >= 0xa1 && id <= 0xad) id += 0x160; // WM_NC*BUTTON*
            if (id != 0x201 && id != 0x204 && id != 0x207 && id != 0x20b) return true;
            auto target = windows.get(msg.hwnd);
            if (!target || target->atom == 32768) return true;
            msg = {0x1f}; // End the loop without removing or reposting the press.
            return false;
        };
        const auto categories = r.flags >> 16;
        if (!categories || (categories & post_bits)) {
            if (take_posted(r, msg, accepts, remove)) return true;
        }
        const auto wanted = categories ? categories & input_bits : input_bits;
        if (wanted) {
            changed &= ~wanted;
            if (input.take(msg, [&](const auto& m) {
                return (wanted & input_category(m.message)) && matches(m.message, r.first, r.last) && accepts(m.hwnd);
            }, remove)) return true;
        }
        if (take_paint(r, msg, accepts, windows)) {
            stamp(msg);
            return true;
        }
        if (categories && !(categories & qs_timer)) return false;
        if (!matches(timer, r.first, r.last) && !matches(systimer, r.first, r.last)) return false;
        changed &= ~qs_timer;
        return timers.take(r, msg, [&](const PostedMessage& m) {
            return matches(m.message, r.first, r.last) && accepts(m.hwnd);
        }, stamp);
    }

    bool take_paint(const QueueRequest& r, PostedMessage& msg, const auto& accepts, const WindowStore& windows) {
        const auto categories = r.flags >> 16;
        if ((categories && !(categories & qs_paint)) || !matches(paint, r.first, r.last)) return false;
        auto it = std::find_if(dirty.begin(), dirty.end(), [&](auto& d) { return accepts(d.first); });
        if (it == dirty.end()) return false;
        for (auto next = std::next(it); next != dirty.end(); ++next)
            if (accepts(next->first) && windows.paints_before(next->first, it->first)) it = next;
        changed &= ~qs_paint;
        msg = {paint, static_cast<u32>(interrupt_time_100ns() / 10000), 0, 0, it->first};
        // PM_REMOVE consumes internal paints, never the update region.
        if (r.op == QueueOp::Get || (r.flags & 1)) {
            it->second.internal = false;
            if (it->second.pieces.empty() && !it->second.frame) validate(it->first);
        }
        return true;
    }

    bool take_posted(const QueueRequest& r, PostedMessage& msg, const auto& accepts, const auto& remove) {
        changed &= ~posted;
        if (!r.first && !r.last) changed &= ~all_posted;
        auto it = std::find_if(messages.begin(), messages.end(), [&](const auto& m) {
            return matches(m.message, r.first, r.last) && (m.message == quit || accepts(m.hwnd));
        });
        if (it != messages.end()) {
            msg = *it;
            if (remove()) messages.erase(it);
        } else if (quitting) {
            msg = *quitting;
            if (remove()) quitting.reset();
        } else return false;
        return true;
    }
};

void NtSession::update_event_mask() {
    u32 mask = 0;
    for (auto& [id, hook] : event_hooks) mask |= hook.mask;
    user_table->set_event_mask(mask);
}

void NtSession::release_queue(u64 tid) {
    queues.erase(tid);
    if (std::erase_if(event_hooks, [&](const auto& pair) {
        if (pair.second.tid != tid) return false;
        user_table->release_event_hook(pair.first);
        return true;
    })) update_event_mask();
}

void NtSession::notify_event(const Conn& source, u32 event, u64 hwnd, i32 object, i32 child) {
    if (event_hooks.empty()) return;
    auto time = input_tick();
    for (const auto& [id, hook] : event_hooks) {
        if (event < hook.first || event > hook.last ||
            (hook.filter_pid && hook.filter_pid != source.pid) || (hook.filter_tid && hook.filter_tid != source.tid) ||
            ((hook.flags & 1) && hook.tid == source.tid) || ((hook.flags & 2) && hook.pid == source.pid) ||
            !windows.on_desktop(hwnd, hook.desktop)) continue;
        auto& q = *queues.at(hook.tid);
        if (q.events.size() >= queue_limit) continue;
        q.events.push_back({hook.procedure, id, event, 0, hwnd, object, child, u32(source.tid), time});
        q.changed |= sent;
        if (q.mask & sent) q.wake();
    }
}

void ensure_window_queue(NtSession& session, u64 tid) {
    auto& slot = session.queues[tid];
    if (!slot) slot = std::make_shared<MessageQueue>();
}

QueueCursor& NtSession::cursor(u64 tid) {
    ensure_window_queue(*this, tid);
    return queues.at(tid)->cursor;
}

void clear_window_paint(NtSession& session, u64 tid, u64 hwnd) {
    auto it = session.queues.find(tid);
    if (it != session.queues.end()) it->second->validate(hwnd);
    session.user_table->set_dirty(hwnd, false);
}

void collect_user_timers(NtSession& session, Clock::time_point now, Clock::time_point& wake) {
    for (auto& [tid, q] : session.queues) {
        q->timers.expire(now, wake, [&](u32 message) {
            q->changed |= qs_timer;
            if ((q->mask & qs_timer) && matches(message, q->first, q->last)) q->wake();
        });
    }
}

void forget_window_messages(NtSession& session, u64 tid, u64 hwnd) {
    auto it = session.queues.find(tid);
    if (it == session.queues.end()) return;
    auto& q = *it->second;
    q.validate(hwnd);
    q.timers.destroy(hwnd);
    if (!q.timers.ready()) q.changed &= ~qs_timer;
    // A callback already executing can destroy its own HWND and still return
    // a result. Only abandon sends that have not entered the window proc.
    std::erase_if(q.pending, [&](const auto& entry) {
        const auto& call = entry.second;
        if (call.msg.hwnd != hwnd) return false;
        q.complete(call, {});
        return true;
    });
    std::erase_if(q.window_changes, [hwnd](const auto& m) { return m.hwnd == hwnd; });
    if (!q.has_sent()) q.changed &= ~sent;
    q.input.destroy(hwnd);
    q.changed &= ~input_bits | q.present();
}

void expose_parent(NtSession& session, const WindowInfo& child, const WindowInfo& next) {
    auto parent = session.windows.get(child.parent);
    if (!parent || !session.windows.paint_root(*parent)) return;
    auto it = session.queues.find(parent->tid);
    if (it == session.queues.end()) return;
    auto f = frame_insets(*parent);
    DamageRect client{0, 0, parent->width - f.left - f.right, parent->height - f.top - f.bottom};
    auto bounds = [&](const WindowInfo& w) {
        return client.intersect({w.x, w.y, i32(std::min<i64>(INT32_MAX, i64(w.x) + w.width)),
                                 i32(std::min<i64>(INT32_MAX, i64(w.y) + w.height))});
    };
    auto old = bounds(child);
    if (old.empty()) return;
    Damage exposed;
    exposed.pieces.push_back(old);
    if (child.parent == next.parent && (next.style & 0x10000000)) exposed.subtract(bounds(next));
    for (auto rect : exposed.pieces) it->second->redraw(parent->hwnd, rect, 5);
    if (!exposed.pieces.empty()) session.user_table->set_dirty(parent->hwnd, true);
}

void post_display_message(NtSession& session, u64 tid, PostedMessage msg) {
    auto it = session.queues.find(tid);
    if (it == session.queues.end()) return;
    auto& queue = *it->second;
    if (msg.message == paint || msg.message == 0x85) {
        auto w = session.windows.get(msg.hwnd);
        if (!w || !session.windows.paint_root(*w)) return;
    }
    if (msg.message == 0x47 || msg.message == 0x2e0 || msg.message == 0x2e2 || msg.message == 0x2e3) {
        // These are synchronous window notifications, never guest MSGs (even PM_NOREMOVE).
        auto& changes = queue.window_changes;
        // The callback reads the latest bounds. Retain both kinds of change
        // across a burst of host configurations, never across a DPI change.
        if (msg.message == 0x47 && !changes.empty() && changes.back().message == msg.message &&
            changes.back().hwnd == msg.hwnd) {
            changes.back().wparam |= msg.wparam;
            changes.back().lparam |= msg.lparam;
        } else changes.push_back(msg);
        queue.changed |= sent;
        if (queue.mask & sent) queue.wake();
    } else if (msg.message == paint) {
        queue.validate(msg.hwnd);
        queue.redraw(msg.hwnd, {0, 0, i32(msg.wparam), i32(msg.lparam)}, 5);
        session.user_table->set_dirty(msg.hwnd, queue.dirty.contains(msg.hwnd));
    } else if (auto category = input_category(msg.message)) {
        queue.post(msg, false, category);
    } else if (queue.messages.size() < queue_limit) queue.post(msg, false);
}

bool NtSession::resolve_frame() {
    FrameMode mode = FrameMode::Classic;
    if (theme_active && user_table->color_mode() != ColorMode::HighContrast)
        mode = request_composition && composition_available ? FrameMode::Composited : FrameMode::Basic;
    if (user_table->frame_mode() == mode) return false;
    user_table->set_frame_mode(mode);
    if (request_composition) {
        LOG_INFO("[frame] %s", mode == FrameMode::Classic ? "classic (theme inactive or high contrast)" :
                 mode == FrameMode::Basic ? "basic (composition unavailable)" : "composited");
    }
    return true;
}

void NtSession::set_profile(u32 profile) {
    // 0/1/2 = light/dark/high contrast, 3/4 = dark system/apps only.
    auto mode = profile == 2 ? ColorMode::HighContrast :
                profile == 1 || profile == 4 ? ColorMode::Dark : ColorMode::Default;
    bool system_dark = profile == 1 || profile == 3;
    if (mode == user_table->color_mode() && system_dark == user_table->system_dark()) return;
    user_table->set_colors(mode, system_dark, accent);
    // Keep the style mapped for high-contrast-aware applications, but do
    // not install the Aero non-client hook over classic caption colors.
    user_table->set_theme_hook(theme_hook_owner && mode != ColorMode::HighContrast);
    resolve_frame();
    notify_theme(true, true);
}

void NtSession::set_accent(u32 value, bool frame) {
    if (accent == value && frame_accent == frame) return;
    frame_accent = frame;
    accent = value;
    auto mode = user_table->color_mode();
    if (mode == ColorMode::HighContrast) return;
    user_table->set_colors(mode, user_table->system_dark(), accent);
    notify_theme(true, false);
}

void NtSession::notify_theme(bool colors, bool theme) {
    WindowRequest all{WindowOp::Enumerate};
    all.flags = 1; // descendants too, but not message-only windows
    for (auto hwnd : windows.request(all, *user_table, 0, 0, input_desktop).handles) {
        const auto* w = windows.get(hwnd);
        if (colors) {
            post_display_message(*this, w->tid, {0x15, 0, 0, 0, hwnd}); // WM_SYSCOLORCHANGE
            post_display_message(*this, w->tid, {0x1a, 0, 0, 0, hwnd}); // WM_SETTINGCHANGE
        }
        if (theme) post_display_message(*this, w->tid, {0x31a, 0, 0, 0, hwnd});
        if (!(w->style & 0x10000000)) continue;
        post_display_message(*this, w->tid, {0x85, 0, 1, 0, hwnd});
        auto frame = frame_insets(*w);
        int width = w->width - frame.left - frame.right;
        int height = w->height - frame.top - frame.bottom;
        if (width > 0 && height > 0)
            post_display_message(*this, w->tid, {paint, 0, u64(width), u64(height), hwnd});
    }
}

void Server::handle_queue(Conn& conn, BufIn& in, NtSession& session, const std::shared_ptr<Object>& desktop) {
    QueueRequest r{static_cast<QueueOp>(in.r32()), in.r32(), in.r32(), in.r32(), in.r32()};
    r.msg = {in.r32(), 0, in.r64(), in.r64(), in.r64(), in.r64()};
    if (!in.ok || in.at != in.n || r.op > QueueOp::NotifyEvent)
        return reply_status(conn, st::INVALID_PARAMETER);

    ensure_window_queue(session, conn.tid);
    auto& slot = session.queues.at(conn.tid);
    auto& queue = *slot;
    bool waiting = false;
    u32 result = 0;
    PostedMessage msg;
    WinEvent event{};
    switch (r.op) {
        case QueueOp::SetEventHook: {
            if (!r.msg.lparam || r.first > r.last || (r.flags & ~3u))
                return reply_status(conn, st::INVALID_PARAMETER);
            if (r.tid && !session.queues.contains(r.tid)) return reply_status(conn, st::INVALID_CID);
            result = session.user_table->create_event_hook(conn.tid);
            if (!result) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            session.event_hooks.emplace(result, NtSession::EventHook{conn.pid, conn.tid, r.msg.lparam,
                r.first, r.last, u32(r.msg.wparam), r.tid, r.flags, event_mask(r.first, r.last), desktop});
            session.update_event_mask();
            break;
        }
        case QueueOp::UnhookEvent: {
            auto it = session.event_hooks.find(r.first);
            if (it == session.event_hooks.end() || it->second.tid != conn.tid)
                return reply_status(conn, st::INVALID_HANDLE);
            session.user_table->release_event_hook(it->first);
            session.event_hooks.erase(it);
            session.update_event_mask();
            std::erase_if(queue.events, [&](const WinEvent& e) { return e.hook == r.first; });
            if (!queue.has_sent()) queue.changed &= ~sent;
            result = 1;
            break;
        }
        case QueueOp::NotifyEvent: {
            if (!session.windows.on_desktop(r.msg.hwnd, desktop)) return reply_status(conn, st::INVALID_HANDLE);
            session.notify_event(conn, r.msg.message, r.msg.hwnd, i32(r.msg.wparam), i32(r.msg.lparam));
            result = 1;
            break;
        }
        case QueueOp::SetTimer:
        case QueueOp::KillTimer: {
            const auto message = (r.flags & 1) ? systimer : timer;
            if (r.msg.hwnd) {
                auto target = session.windows.get(r.msg.hwnd);
                if (!target || target->tid != conn.tid) return reply_status(conn, st::INVALID_HANDLE);
            }
            if (r.op == QueueOp::SetTimer) {
                msg.wparam = queue.timers.set(message, r.msg.hwnd, r.msg.wparam, r.first,
                                              message == timer ? r.msg.lparam : 0);
                if (!msg.wparam) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                result = 1;
            } else result = queue.timers.kill(message, r.msg.hwnd, r.msg.wparam);
            if (!queue.timers.ready()) queue.changed &= ~qs_timer;
            break;
        }
        case QueueOp::Invalidate:
        case QueueOp::Validate:
        case QueueOp::UpdateRegion:
        case QueueOp::BeginPaint: {
            WindowRequest lookup{WindowOp::Lookup};
            lookup.window.hwnd = r.msg.hwnd;
            auto target = session.windows.request(lookup, *session.user_table, conn.pid, conn.tid, desktop);
            if (target.error) return reply_status(conn, st::INVALID_HANDLE);
            const auto& w = target.window;
            auto owner = session.queues.find(w.tid);
            if (owner == session.queues.end()) return reply_status(conn, st::INVALID_HANDLE);
            auto& q = *owner->second;
            auto f = frame_insets(w);
            DamageRect client{0, 0, std::max(0, w.width) - f.left - f.right,
                                    std::max(0, w.height) - f.top - f.bottom};
            if (r.op == QueueOp::Invalidate || r.op == QueueOp::Validate) {
                // An empty DC clip is too late: buffered controls can paint
                // into a private bitmap and reuse it when first shown.
                if (r.op == QueueOp::Invalidate && !session.windows.paint_root(w)) break;
                // Whole-client validation also removes any stale damage
                // beyond the new client boundary after a resize.
                if (r.op == QueueOp::Validate && !r.first && !(r.flags & 1))
                    client = {0, 0, INT32_MAX, INT32_MAX};
                auto flags = r.flags;
                if (r.first) {
                    DamageRect requested{i32(r.msg.wparam), i32(r.msg.wparam >> 32),
                                         i32(r.msg.lparam), i32(r.msg.lparam >> 32)};
                    if (requested.empty() || (requested.left >= 0 && requested.top >= 0 &&
                        requested.right <= client.right && requested.bottom <= client.bottom))
                        flags &= ~0xc00u; // A client-only update cannot invalidate or validate the frame.
                    client = client.intersect(requested);
                }
                q.redraw(w.hwnd, client, flags);
                session.user_table->set_dirty(w.hwnd, q.dirty.contains(w.hwnd));
                break;
            }
            auto it = q.dirty.find(w.hwnd);
            DamageRect b{};
            if (it != q.dirty.end()) b = it->second.bounds().intersect(client);
            if (b.empty()) b = {};
            u64 cookie = 0;
            bool full = false;
            if (r.op == QueueOp::BeginPaint && r.msg.lparam &&
                (w.tid != conn.tid || !displays[session.id].begin_paint(session, w, r.msg, !b.empty(), cookie, full)))
                return reply_status(conn, st::INVALID_HANDLE);
            if (full) b = client;
            if (it == q.dirty.end()) {
                msg.cookie = cookie;
                result = cookie != 0;
                break;
            }
            msg = {it->second.erase, 0, pair32(b.left, b.top), pair32(b.right, b.bottom), w.hwnd, cookie};
            // Only the owner can claim the pending frame. Consume before
            // reentering the window procedure so a nested redraw survives.
            if (it->second.frame && w.tid == conn.tid &&
                (r.op == QueueOp::BeginPaint || (r.flags & 0x300))) {
                msg.message |= 2;
                it->second.frame = false;
                if (r.op == QueueOp::UpdateRegion && !it->second.internal && it->second.pieces.empty())
                    clear_window_paint(session, w.tid, w.hwnd);
            }
            result = 1;
            if (r.op == QueueOp::BeginPaint) {
                clear_window_paint(session, w.tid, w.hwnd);
                if (w.style & (1u << 29)) break; // minimized: no child paints
                // Children share the parent's backing store. Repaint covered
                // areas after the parent, including on a fresh resize surface.
                WindowRequest children{WindowOp::Children};
                children.window.hwnd = w.hwnd;
                for (auto id : session.windows.request(children, *session.user_table, conn.pid, conn.tid, desktop).handles) {
                    auto child = session.windows.get(id);
                    if (!child || !(child->style & 0x10000000)) continue;
                    auto target = session.queues.find(child->tid);
                    if (target == session.queues.end()) continue;
                    auto frame = frame_insets(*child);
                    i64 x = i64(child->x) + frame.left, y = i64(child->y) + frame.top;
                    auto local = [](i64 delta, int extent) { return i32(std::clamp<i64>(delta, 0, std::max(0, extent))); };
                    int width = child->width - frame.left - frame.right, height = child->height - frame.top - frame.bottom;
                    // Claim nonclient damage with this child's BeginPaint. Posting
                    // WM_NCPAINT ahead of earlier siblings lets them erase its edge.
                    bool border = (frame.left || frame.top || frame.right || frame.bottom) &&
                        b.left < i64(child->x) + child->width && b.right > child->x &&
                        b.top < i64(child->y) + child->height && b.bottom > child->y &&
                        (b.left < x || b.top < y || b.right > x + width || b.bottom > y + height);
                    DamageRect area{local(b.left - x, width), local(b.top - y, height),
                                    local(b.right - x, width), local(b.bottom - y, height)};
                    if (area.empty() && !border) continue;
                    target->second->redraw(id, area, border ? 0x405 : 5);
                    session.user_table->set_dirty(id, true);
                }
            }
            break;
        }
        case QueueOp::Send:
        case QueueOp::Post: {
            u64 tid = r.tid;
            if (r.msg.hwnd) {
                WindowRequest lookup{};
                lookup.op = WindowOp::Lookup;
                lookup.window.hwnd = r.msg.hwnd;
                auto target = session.windows.request(lookup, *session.user_table, conn.pid, conn.tid, desktop);
                if (target.error) return reply_status(conn, st::INVALID_HANDLE);
                if ((r.op == QueueOp::Post || r.flags || target.window.pid != conn.pid) &&
                    needs_capture(r.msg.message, r.msg.wparam)) return reply_status(conn, st::NOT_SUPPORTED);
                tid = target.window.tid;
                r.msg.hwnd = target.window.hwnd;
            }
            auto it = session.queues.find(tid);
            if (it == session.queues.end()) return reply_status(conn, st::INVALID_CID);
            if (r.op == QueueOp::Send) {
                if (!r.msg.hwnd || tid == conn.tid) return reply_status(conn, st::INVALID_PARAMETER);
                auto& target = *it->second;
                if (target.pending.size() >= queue_limit) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                MessageQueue::Incoming call{r.msg, slot};
                msg.cookie = call.msg.cookie = ++next_cookie;
                if (r.flags == QueueRequest::notify) {
                    call.delivery = QueueReply::notify;
                    call.sender.reset();
                } else if (r.flags == QueueRequest::callback) {
                    call.delivery = QueueReply::callback;
                } else if (!r.flags) {
                    queue.outgoing.emplace(msg.cookie, MessageQueue::Outgoing{it->second, {}});
                } else return reply_status(conn, st::INVALID_PARAMETER);
                target.pending.emplace(msg.cookie, std::move(call));
                // A thread asleep in GetMessage was responsive until this wakeup.
                if (target.mask & sent) target.last_pump = Clock::now();
                target.changed |= sent;
                if (target.mask & sent) target.wake();
                result = 1;
                break;
            }
            if (it->second->messages.size() >= queue_limit) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            if (auto display = displays.find(session.id); display != displays.end())
                display->second.stamp_cursor(session, r.msg);
            it->second->post(r.msg, false);
            break;
        }
        case QueueOp::PollSend: {
            auto call = queue.outgoing.find(r.msg.cookie);
            if (call == queue.outgoing.end()) return reply_status(conn, st::INVALID_PARAMETER);
            if (call->second.result) {
                msg.wparam = *call->second.result;
                result = 1;
                queue.outgoing.erase(call);
            } else if (call->second.receiver.expired()) {
                queue.outgoing.erase(call);
                return reply_status(conn, st::THREAD_IS_TERMINATING);
            } else {
                bool hung = (r.flags & (QueueRequest::abort_hung | QueueRequest::extend_responsive)) &&
                            Clock::now() - call->second.receiver.lock()->last_pump >= std::chrono::seconds(5);
                bool expired = (r.flags & QueueRequest::expired) &&
                               (!(r.flags & QueueRequest::extend_responsive) || hung);
                if (expired || (r.flags & QueueRequest::cancel) || (hung && (r.flags & QueueRequest::abort_hung))) {
                    // Withdraw a queued call, or detach an already running WndProc.
                    // Its eventual ReplySend can no longer complete this transaction.
                    queue.detach(call->first, call->second);
                    queue.outgoing.erase(call);
                    if (queue.waiting == r.msg.cookie) queue.waiting = queue.mask = 0;
                    return reply_status(conn, st::IO_TIMEOUT);
                }
                bool block = r.flags & QueueRequest::block;
                if (!block && (result = queue.take_sent(msg, event))) break;
                if (!queue.arm(ntsync_device(), block ? 0 : sent, false)) {
                    queue.detach(call->first, call->second);
                    queue.outgoing.erase(call);
                    return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                }
                queue.waiting = r.msg.cookie;
                waiting = true;
            }
            break;
        }
        case QueueOp::ReplySend: {
            auto call = queue.active.extract(r.msg.cookie);
            if (call.empty()) return reply_status(conn, st::INVALID_PARAMETER);
            queue.complete(call.mapped(), r.msg.wparam);
            break;
        }
        case QueueOp::Quit:
            r.msg.message = quit;
            queue.post(r.msg, true);
            break;
        case QueueOp::Peek:
        case QueueOp::Get:
            queue.last_pump = Clock::now();
            if (!(r.flags >> 16) || ((r.flags >> 16) & sent)) result = queue.take_sent(msg, event);
            if (!result) result = queue.take(r, msg, session.windows, [&](PostedMessage& generated) {
                if (auto display = displays.find(session.id); display != displays.end())
                    display->second.stamp_cursor(session, generated);
            });
            if (result == 1 && (r.op == QueueOp::Get || (r.flags & 1)) &&
                (msg.message == 0x200 || msg.message == 0x202)) {
                if (auto display = displays.find(session.id); display != displays.end())
                    display->second.record_pointer_target(msg);
            }
            if (!result && r.op == QueueOp::Get) {
                if (!queue.arm(ntsync_device(), post_bits | sent | input_bits | qs_paint | qs_timer, false,
                               r.first, r.last))
                    return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                waiting = true;
            }
            break;
        case QueueOp::Arm: {
            const u32 input = (r.flags & 4) ? queue.present() : queue.changed;
            if (!queue.arm(ntsync_device(), r.first, input & r.first))
                return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            waiting = true;
            break;
        }
        case QueueOp::Status:
        case QueueOp::StatusReadonly:
            result = ((queue.present() & r.first) << 16) | (queue.changed & r.first);
            if (r.op == QueueOp::Status) queue.changed &= ~r.first;
            break;
    }
    BufOut out;
    out.b.reserve(result ? 60 : 12);
    out.w32(st::SUCCESS);
    out.w32(result);
    out.w32(waiting);
    if (result == QueueReply::win_event && (r.op == QueueOp::Get || r.op == QueueOp::Peek || r.op == QueueOp::PollSend)) {
        out.w64(event.procedure);
        out.w64(event.hook);
        out.w32(event.event);
        out.w64(event.hwnd);
        out.wi32(event.object);
        out.wi32(event.child);
        out.w32(event.tid);
        out.w32(event.time);
        return reply(conn, out);
    }
    if (result && (r.op == QueueOp::Get || r.op == QueueOp::Peek ||
                   r.op == QueueOp::Send || r.op == QueueOp::PollSend ||
                   r.op == QueueOp::SetTimer ||
                   r.op == QueueOp::BeginPaint || r.op == QueueOp::UpdateRegion)) {
        out.w32(msg.message);
        out.w32(msg.time);
        out.w64(msg.wparam);
        out.w64(msg.lparam);
        out.w64(msg.hwnd);
        out.w64(msg.cookie);
        if (r.op == QueueOp::Get || r.op == QueueOp::Peek) {
            out.w32(msg.x);
            out.w32(msg.y);
        }
    }
    // Reentrant waits must always rearm above; only the fd transfer is shared.
    const bool send_event = waiting && !conn.queue_event_sent;
    reply(conn, out, send_event ? queue.event : -1);
    if (send_event) conn.queue_event_sent = true;
}
}  // namespace nt::server
