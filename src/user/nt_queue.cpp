#include <unistd.h>
#include "abi/callbacks.hpp"
#include "callback.hpp"
#include "user_wait.hpp"
#include "message_internal.hpp"
#include "user_thread.hpp"
#include "vm.hpp"
#include "theme_paint.hpp"
#include "frame.hpp"
#include "csr.hpp"
#include "abi/user_shared.hpp"

namespace nt {
void input_message(PostedMessage& msg);

namespace messages {
u64 post(u32 tid, u32 message, u64 wparam, u64 lparam, u64 hwnd) {
    attach_user_thread();
    QueueRequest request{QueueOp::Post, tid};
    request.msg = {message, 0, wparam, lparam, hwnd};
    auto reply = client().user_queue(request);
    if (reply.status == st::INVALID_CID) return fail(1444);
    if (reply.status == st::INVALID_HANDLE) return fail(1400);
    if (reply.status == st::NOT_SUPPORTED) return fail(1159); // ERROR_MESSAGE_SYNC_ONLY
    if (reply.status == st::INSUFFICIENT_RESOURCES) return fail(1816);
    return ok(reply.status) ? 1 : fail(87);
}

namespace {

thread_local u32 message_time;
thread_local u32 message_pos;

NTSYS(NtUserGetMessagePos) { return message_pos; }

NTSYS(NtUserSetWinEventHook) {
    QueueRequest r{QueueOp::SetEventHook, c.arg32(6), c.arg32(0), c.arg32(1), c.arg32(7)};
    r.msg.wparam = c.arg32(5); // source process filter, zero means all
    r.msg.lparam = c.arg(4);   // WINEVENTPROC, after module and module name
    if (r.flags & ~0xfu) return fail(1004);
    if (!r.msg.lparam) return fail(1427);
    if (r.first > r.last) return fail(1426);
    if ((r.flags & 4) && !c.arg(2)) return fail(1428);
    if (r.flags & ~3u) return fail(50); // no in-context module loading
    attach_user_thread();
    auto reply = client().user_queue(r);
    if (!ok(reply.status)) return fail(reply.status == st::INVALID_CID ? 1444 : 8);
    return reply.result;
}

NTSYS(NtUserUnhookWinEvent) {
    if (c.arg(0) > UINT32_MAX) return fail(6);
    auto reply = client().user_queue({QueueOp::UnhookEvent, 0, c.arg32(0)});
    return ok(reply.status) ? reply.result : fail(6);
}

NTSYS(NtUserNotifyWinEvent) {
    QueueRequest r{QueueOp::NotifyEvent};
    r.msg = {c.arg32(0), 0, c.arg32(2), c.arg32(3), c.arg(1)};
    return ok(client().user_queue(r).status);
}

NTSYS(NtUserPostThreadMessage) { return post(c.arg32(0), c.arg32(1), c.arg(2), c.arg(3)); }

NTSYS(NtUserPostMessage) {
    return post(t_self->tid, c.arg32(1), c.arg(2), c.arg(3), c.arg(0));
}

NTSYS(NtUserPostQuitMessage) {
    attach_user_thread();
    QueueRequest request{QueueOp::Quit};
    request.msg.wparam = c.arg32(0);
    return ok(client().user_queue(request).status);
}

struct GuestMsg {
    u64 hwnd;
    u32 message, pad;
    u64 wparam, lparam;
    u32 time;
    i32 x, y;
    u32 private_data;
};
static_assert(sizeof(GuestMsg) == 48 && offsetof(GuestMsg, time) == 32);

u64 receive(Call& c, bool blocking) {
    const u32 error = blocking ? UINT32_MAX : 0;
    u64 hwnd = c.arg(1);
    if (hwnd && hwnd != UINT64_MAX) {
        auto target = lookup(hwnd);
        if (target.error) return fail(target.error, error);
        hwnd = target.window.hwnd;
    }
    if (!AddressSpace::get().writable(c.arg(0), sizeof(GuestMsg))) return fail(998, error);
    attach_user_thread();
    QueueRequest request{blocking ? QueueOp::Get : QueueOp::Peek, 0, c.arg32(2), c.arg32(3),
                         blocking ? 0 : c.arg32(4)};
    request.msg.hwnd = hwnd;
    for (;;) {
        int fd;
        auto reply = client().user_queue(request, &fd);
        if (!ok(reply.status)) return fail(8, error);
        if (reply.result == 2 || reply.result == QueueReply::win_event)
            return dispatch_sent_message(c, reply, [blocking](Call& next, u64) {
                return receive(next, blocking);
            });
        if (reply.result) {
            auto& m = reply.msg;
            input_message(m);
            bool removed = blocking || (request.flags & 1);
            if (removed && !m.message && m.cookie)
                return receive_drop(c, m, [blocking](Call& next, u64) { return receive(next, blocking); });
            if (removed) observe_removed_message(m);
            // Nonclient updates are sent, not posted. Let the guest override
            // the standard frame before resuming the interrupted message pump.
            if (removed && (m.message == 0x85 || m.message == 0x86 || m.message == 0xa1 || m.message == 0xa3)) {
                auto target = lookup(m.hwnd);
                if (target.error) continue;
                message_time = m.time;
                message_pos = u16(m.x) | (u32(m.y) << 16);
                auto resume = [blocking](Call& next, u64) { return receive(next, blocking); };
                // A display resize invalidates our decoration independently
                // of the guest's WM_NCPAINT (consumed by the theme hook).
                if (m.message == 0x85 && m.wparam == 1 && managed_caption(target.window)) {
                    return paint_frame(c, target.window, user_view()->foreground == m.hwnd,
                        [resume, hwnd = m.hwnd](Call& next, u64) {
                            auto current = lookup(hwnd);
                            if (current.error) return resume(next, 0);
                            return call_window_proc(next, current.window, 0x85, 1, 0, resume);
                        });
                }
                return call_window_proc(c, target.window, m.message, m.wparam, m.lparam, resume);
            }
            u32 text = 0;
            if ((m.message == 0x100 || m.message == 0x104) && (m.cookie & 1)) {
                text = m.lparam >> 32;
                m.lparam = u32(m.lparam);
            }
            const GuestMsg msg{m.hwnd, m.message, 0, m.wparam, m.lparam, m.time, m.x, m.y, text};
            if (!AddressSpace::get().writable(c.arg(0), sizeof(msg))) return fail(998, error);
            std::memcpy(gp<void>(c.arg(0)), &msg, sizeof(msg));
            message_time = m.time;
            message_pos = u16(m.x) | (u32(m.y) << 16);
            if (removed && (m.message == 0xa0 || m.message == 0x200 || m.message == 0x2a2))
                return frame_motion(c, m.hwnd, m.message == 0xa0 ? u16(m.wparam) : 0);
            if (removed && m.message == 0x15 && m.hwnd && m.cookie) {
                auto target = lookup(m.hwnd);
                if (!target.error && target.window.tid == t_self->tid)
                    return theme_control(c, target.window, [](Call&, u64) -> u64 { return 1; });
            }
            return !blocking || m.message != 0x12;
        }
        if (!blocking) return 0;
        auto result = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
        if (fd >= 0) ::close(fd);
        if (result) return error;
    }
}

// USER32 owns the process hook table. Its pump receives a private MSG and
// can call the Real* services to dequeue without recursively entering itself.
struct PumpReply { u64 result; u32 bytes, pad; u64 data; };
static_assert(sizeof(PumpReply) == 24);

u64 pump_receive(Call& c, bool blocking) {
    if (!message_pump_hooked()) return receive(c, blocking);
    const u32 error = blocking ? UINT32_MAX : 0;
    auto output = c.arg(0);
    if (!AddressSpace::get().writable(output, sizeof(GuestMsg))) return fail(998, error);
    struct Packet { u64 hwnd; u32 first, last, flags, get; };
    Packet packet{c.arg(1), c.arg32(2), c.arg32(3), blocking ? 1u : c.arg32(4), blocking};
    auto done = [output, error, blocking](Call&, NTSTATUS s, u64 buf, u32 len) -> u64 {
        auto& vm = AddressSpace::get();
        if (!ok(s) || len != sizeof(PumpReply) || !vm.readable(buf, len)) return error;
        PumpReply reply;
        std::memcpy(&reply, gp<void>(buf), sizeof(reply));
        const auto result = u32(reply.result);
        if (blocking ? result != UINT32_MAX : result != 0) {
            if (reply.bytes != sizeof(GuestMsg) || !vm.readable(reply.data, reply.bytes) ||
                !vm.writable(output, reply.bytes)) return fail(998, error);
            std::memmove(gp<void>(output), gp<void>(reply.data), reply.bytes);
        }
        return result;
    };
    return ok(dispatch_user_callback(c, callback_slot::PumpGetMessage, &packet, sizeof(packet), done)) ? 0 : error;
}

NTSYS(NtUserGetMessage) { return pump_receive(c, true); }
NTSYS(NtUserPeekMessage) { return pump_receive(c, false); }
NTSYS(NtUserRealInternalGetMessage) { return receive(c, c.flag(5)); }

u64 message_wait(Call& c, u32 count, u64 handles, u32 timeout, u32 wake, u32 flags) {
    attach_user_thread();
    int fd;
    auto reply = client().user_queue({QueueOp::Arm, 0, wake, 0, flags}, &fd);
    if (!ok(reply.status)) return fail(8, UINT32_MAX);
    auto result = wait_user_messages(c, count, handles, timeout, flags, fd);
    if (fd >= 0) ::close(fd);
    return result;
}

NTSYS(NtUserMsgWaitForMultipleObjectsEx) {
    return message_wait(c, c.arg32(0), c.arg(1), c.arg32(2), c.arg32(3), c.arg32(4));
}

NTSYS(NtUserRealWaitMessageEx) {
    return message_wait(c, 0, 0, c.arg32(1), c.arg32(0), 0) == 0;
}

NTSYS(NtUserWaitMessage) {
    constexpr u32 wake = 0x04ff;
    if (!message_pump_hooked()) return message_wait(c, 0, 0, UINT32_MAX, wake, 0) == 0;
    u32 packet[] = {wake, UINT32_MAX};
    auto done = [](Call&, NTSTATUS s, u64 buf, u32 len) -> u64 {
        if (!ok(s) || len != sizeof(PumpReply) || !AddressSpace::get().readable(buf, len)) return 0;
        return *gp<u32>(buf);
    };
    dispatch_user_callback(c, callback_slot::PumpWaitMessage, packet, sizeof(packet), done);
    return 0;
}

NTSYS(NtUserGetQueueStatus) {
    attach_user_thread();
    return client().user_queue({QueueOp::Status, 0, c.arg32(0)}).result;
}

NTSYS(NtUserGetQueueStatusReadonly) {
    attach_user_thread();
    return client().user_queue({QueueOp::StatusReadonly, 0, c.arg32(0)}).result;
}

}  // namespace

}  // namespace messages

u32 last_message_time() { return messages::message_time; }

}  // namespace nt
