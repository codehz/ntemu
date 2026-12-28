#include "server_internal.hpp"

#include <deque>
#include <optional>

namespace nt::server {
namespace {
constexpr u32 quit = 0x12, posted = 0x8, all_posted = 0x100;
constexpr u32 post_bits = posted | all_posted;
constexpr size_t queue_limit = 10000;

bool matches(u32 msg, u32 first, u32 last) {
    return msg == quit || (!first && !last) || (msg >= first && msg <= last);
}
}  // namespace

// The server serializes the empty check and arming. Only the owner can drain
// or rearm; its client waits on the borrowed event outside the server loop.
struct MessageQueue {
    std::deque<PostedMessage> messages;
    std::optional<PostedMessage> quitting;
    u32 changed = 0, mask = 0, first = 0, last = 0;
    int event = -1;

    ~MessageQueue() { if (event >= 0) ::close(event); }

    u32 present() const { return messages.empty() && !quitting ? 0 : post_bits; }

    void post(PostedMessage msg, bool synthetic) {
        msg.time = static_cast<u32>(interrupt_time_100ns() / 10000);
        if (synthetic) quitting = msg;
        else messages.push_back(msg);
        changed |= post_bits;
        if ((mask & post_bits) && matches(msg.message, first, last)) {
            ntsync::event_set(event);
            mask = 0;
        }
    }

    bool arm(int dev, u32 bits, bool ready, u32 lo = 0, u32 hi = 0) {
        if (event < 0) event = ntsync::create_event(dev, true, false);
        if (event < 0) return false;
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
            return matches(m.message, r.first, r.last);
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

void Server::handle_queue(Conn& conn, BufIn& in, NtSession& session) {
    QueueRequest r{static_cast<QueueOp>(in.r32()), in.r32(), in.r32(), in.r32(), in.r32()};
    r.msg = {in.r32(), 0, in.r64(), in.r64()};
    if (!in.ok || in.at != in.n || r.op > QueueOp::StatusReadonly)
        return reply_status(conn, st::INVALID_PARAMETER);

    auto& slot = session.queues[conn.tid];
    if (!slot) slot = std::make_shared<MessageQueue>();
    auto& queue = *slot;
    int fd = -1;
    u32 result = 0;
    PostedMessage msg;
    switch (r.op) {
        case QueueOp::Post: {
            auto it = session.queues.find(r.tid);
            if (it == session.queues.end()) return reply_status(conn, st::INVALID_CID);
            if (it->second->messages.size() >= queue_limit) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            it->second->post(r.msg, false);
            break;
        }
        case QueueOp::Quit:
            r.msg.message = quit;
            queue.post(r.msg, true);
            break;
        case QueueOp::Peek:
        case QueueOp::Get:
            result = queue.take(r, msg);
            if (!result && r.op == QueueOp::Get) {
                if (!queue.arm(ntsync_device(), post_bits, false, r.first, r.last))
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
    if (result && (r.op == QueueOp::Get || r.op == QueueOp::Peek)) {
        out.w32(msg.message);
        out.w32(msg.time);
        out.w64(msg.wparam);
        out.w64(msg.lparam);
    }
    reply(conn, out, fd);
}
}  // namespace nt::server
