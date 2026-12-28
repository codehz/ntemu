#include <unistd.h>
#include "user_wait.hpp"
#include "message_internal.hpp"
#include "user_thread.hpp"
#include "vm.hpp"
#include "scroll_input.hpp"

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
        if (reply.result == 2)
            return dispatch_sent_message(c, reply.msg, [blocking](Call& next, u64) {
                return receive(next, blocking);
            });
        if (reply.result) {
            auto& m = reply.msg;
            input_message(m);
            bool removed = blocking || (request.flags & 1);
            if (removed) observe_removed_message(m);
            if (removed && scroll_mouse(m)) {
                auto target = lookup(m.hwnd);
                if (target.error) continue;
                bool vertical = scroll_press.hwnd ? scroll_press.vertical : m.wparam == 7;
                int code = scroll_request(target.window, m, vertical);
                if (code < 0) continue;
                u32 message = vertical ? 0x115 : 0x114; // WM_VSCROLL / WM_HSCROLL
                u32 wp = code;
                if (code == thumb_track || code == thumb_position) wp |= u32(scroll_press.pos) << 16;
                auto resume = [blocking](Call& next, u64) { return receive(next, blocking); };
                if (code == thumb_position) {
                    auto finished = scroll_press;
                    scroll_press = {};
                    return call_window_proc(c, target.window, message, wp, 0,
                        [finished, message, resume](Call& next, u64) {
                            // Keep the full track position available through SB_THUMBPOSITION.
                            if (scroll_press.hwnd == finished.hwnd && scroll_press.thumb &&
                                scroll_press.vertical == finished.vertical) return resume(next, 0);
                            track_scroll(finished.hwnd, finished.vertical, finished.pos, false);
                            auto current = lookup(finished.hwnd);
                            if (current.error) return resume(next, 0);
                            return call_window_proc(next, current.window, message, end_scroll, 0, resume);
                        });
                }
                if (code == end_scroll) scroll_press = {};
                return call_window_proc(c, target.window, message, wp, 0, resume);
            }
            // Nonclient updates are sent, not posted. Let the guest override
            // the standard frame before resuming the interrupted message pump.
            if (removed && (m.message == 0x85 || m.message == 0xa1 || m.message == 0xa3)) {
                auto target = lookup(m.hwnd);
                if (target.error) continue;
                return call_window_proc(c, target.window, m.message, m.wparam, m.lparam,
                                        [blocking](Call& next, u64) { return receive(next, blocking); });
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
            return !blocking || m.message != 0x12;
        }
        if (!blocking) return 0;
        auto result = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
        if (fd >= 0) ::close(fd);
        if (result) return error;
    }
}

NTSYS(NtUserGetMessage) { return receive(c, true); }
NTSYS(NtUserPeekMessage) { return receive(c, false); }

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

NTSYS(NtUserWaitMessage) { return message_wait(c, 0, 0, UINT32_MAX, 0x04ff, 0) == 0; }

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
