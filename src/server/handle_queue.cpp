#include "server_internal.hpp"

#include <deque>
#include <optional>

namespace nt::server {
namespace {
constexpr u32 quit = 0x12, posted = 0x8, all_posted = 0x100;
constexpr u32 post_bits = posted | all_posted;
constexpr u32 sent = 0x40;
u64 next_cookie = 0; // Only allocated on the server loop.
constexpr size_t queue_limit = 10000;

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
    // A send stays on both queues through callback completion. Weak links
    // let either thread exit even when sends form a cycle.
    struct Incoming {
        PostedMessage msg;
        std::weak_ptr<MessageQueue> sender;
    };
    struct Outgoing {
        std::weak_ptr<MessageQueue> receiver;
        std::optional<u64> result;
    };
    std::map<u64, Incoming> pending, active;
    std::map<u64, Outgoing> outgoing;
    u64 waiting = 0;
    std::deque<PostedMessage> messages;
    std::optional<PostedMessage> quitting;
    u32 changed = 0, mask = 0, first = 0, last = 0;
    int event = -1;

    void wake() {
        ntsync::event_set(event);
        mask = 0;
        waiting = 0;
    }

    ~MessageQueue() {
        for (auto& [id, call] : outgoing) {
            if (auto target = call.receiver.lock()) {
                target->pending.erase(id);
                target->active.erase(id);
                if (target->pending.empty()) target->changed &= ~sent;
            }
        }
        for (auto calls : {&pending, &active}) {
            for (auto& [id, call] : *calls) {
                if (auto sender = call.sender.lock(); sender && sender->waiting == id) sender->wake();
            }
        }
        if (event >= 0) ::close(event);
    }

    u32 present() const {
        return (messages.empty() && !quitting ? 0 : post_bits) | (pending.empty() ? 0 : sent);
    }

    bool take_sent(PostedMessage& msg) {
        changed &= ~sent;
        if (pending.empty()) return false;
        auto call = pending.extract(pending.begin());
        msg = call.mapped().msg;
        active.insert(std::move(call));
        return true;
    }

    void post(PostedMessage msg, bool synthetic) {
        msg.time = static_cast<u32>(interrupt_time_100ns() / 10000);
        if (synthetic) quitting = msg;
        else messages.push_back(msg);
        changed |= post_bits;
        if ((mask & post_bits) && matches(msg.message, first, last)) wake();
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

    bool take(const QueueRequest& r, PostedMessage& msg) {
        const auto categories = r.flags >> 16;
        if (categories && !(categories & post_bits)) return false;
        changed &= ~posted;
        if (!r.first && !r.last) changed &= ~all_posted;
        bool remove = r.op == QueueOp::Get || (r.flags & 1);
        auto it = std::find_if(messages.begin(), messages.end(), [&](const auto& m) {
            const u64 hwnd = r.msg.hwnd;
            return matches(m.message, r.first, r.last) &&
                   (!hwnd || (hwnd == UINT64_MAX ? !m.hwnd : hwnd == m.hwnd));
        });
        if (it != messages.end()) {
            msg = *it;
            if (remove) messages.erase(it);
        } else if (quitting) {
            msg = *quitting;
            if (remove) quitting.reset();
        } else return false;
        return true;
    }
};

void ensure_window_queue(NtSession& session, u64 tid) {
    auto& slot = session.queues[tid];
    if (!slot) slot = std::make_shared<MessageQueue>();
}

void Server::handle_queue(Conn& conn, BufIn& in, NtSession& session) {
    QueueRequest r{static_cast<QueueOp>(in.r32()), in.r32(), in.r32(), in.r32(), in.r32()};
    r.msg = {in.r32(), 0, in.r64(), in.r64(), in.r64(), in.r64()};
    if (!in.ok || in.at != in.n || r.op > QueueOp::ReplySend)
        return reply_status(conn, st::INVALID_PARAMETER);

    ensure_window_queue(session, conn.tid);
    auto& slot = session.queues.at(conn.tid);
    auto& queue = *slot;
    int fd = -1;
    u32 result = 0;
    PostedMessage msg;
    switch (r.op) {
        case QueueOp::Send:
        case QueueOp::Post: {
            u64 tid = r.tid;
            if (r.msg.hwnd) {
                WindowRequest lookup{};
                lookup.op = WindowOp::Lookup;
                lookup.window.hwnd = r.msg.hwnd;
                const auto& desktop = conn.thread->desktop ? conn.thread->desktop : ss.procs.at(conn.pid)->default_desktop;
                auto target = session.windows.request(lookup, *session.user_table, conn.pid, conn.tid, desktop);
                if (target.error) return reply_status(conn, st::INVALID_HANDLE);
                if ((r.op == QueueOp::Post || target.window.pid != conn.pid) &&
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
                msg.cookie = r.msg.cookie = ++next_cookie;
                queue.outgoing.emplace(msg.cookie, MessageQueue::Outgoing{it->second, {}});
                target.pending.emplace(msg.cookie, MessageQueue::Incoming{r.msg, slot});
                target.changed |= sent;
                if (target.mask & sent) target.wake();
                result = 1;
                break;
            }
            if (it->second->messages.size() >= queue_limit) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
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
            } else if (queue.take_sent(msg)) {
                result = 2;
            } else {
                if (!queue.arm(ntsync_device(), sent, false)) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                queue.waiting = r.msg.cookie;
                fd = queue.event;
            }
            break;
        }
        case QueueOp::ReplySend: {
            auto call = queue.active.extract(r.msg.cookie);
            if (call.empty()) return reply_status(conn, st::INVALID_PARAMETER);
            if (auto sender = call.mapped().sender.lock()) {
                auto& out = sender->outgoing.at(r.msg.cookie);
                out.result = r.msg.wparam;
                out.receiver.reset();
                if (sender->waiting == r.msg.cookie) sender->wake();
            }
            break;
        }
        case QueueOp::Quit:
            r.msg.message = quit;
            queue.post(r.msg, true);
            break;
        case QueueOp::Peek:
        case QueueOp::Get:
            if ((!(r.flags >> 16) || ((r.flags >> 16) & sent)) && queue.take_sent(msg)) result = 2;
            else result = queue.take(r, msg);
            if (!result && r.op == QueueOp::Get) {
                if (!queue.arm(ntsync_device(), post_bits | sent, false, r.first, r.last))
                    return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                fd = queue.event;
            }
            break;
        case QueueOp::Arm: {
            const u32 input = (r.flags & 4) ? queue.present() : queue.changed;
            if (!queue.arm(ntsync_device(), r.first, input & r.first))
                return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            fd = queue.event;
            break;
        }
        case QueueOp::Status:
        case QueueOp::StatusReadonly:
            result = ((queue.present() & r.first) << 16) | (queue.changed & r.first);
            if (r.op == QueueOp::Status) queue.changed &= ~r.first;
            break;
    }
    BufOut out;
    out.w32(st::SUCCESS);
    out.w32(result);
    if (result && (r.op == QueueOp::Get || r.op == QueueOp::Peek ||
                   r.op == QueueOp::Send || r.op == QueueOp::PollSend)) {
        out.w32(msg.message);
        out.w32(msg.time);
        out.w64(msg.wparam);
        out.w64(msg.lparam);
        out.w64(msg.hwnd);
        out.w64(msg.cookie);
    }
    reply(conn, out, fd);
}
}  // namespace nt::server
