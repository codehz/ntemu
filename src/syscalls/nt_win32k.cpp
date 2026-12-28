#include <unistd.h>
#include "kernel_client.hpp"
#include "user_wait.hpp"
#include "boot.hpp"
#include "csr.hpp"
#include "syscall.hpp"
#include "gdi.hpp"
#include "vm.hpp"
#include "window_call.hpp"
#include "frame.hpp"
#include "menu.hpp"

namespace nt {
u64 input_state(u32 index);
void input_message(PostedMessage& msg);

namespace {

// USER32 consults Win32ThreadInfo even in console processes. The thread can
// have an identity before its first queue operation; don't allocate it here.
u64 attach_user_thread() {
    auto& info = *gp<u64>(t_self->teb + 0x78);
    if (!info && attach_user_desktop(t_self->teb)) {
        info = t_self->teb + 0x800;
        attach_control_state();
    }
    return info;
}

thread_local u32 message_time;

constexpr u32 ismex_send = 1, ismex_replied = 8;
struct SentCall {
    u64 cookie;
    u32 flags;
};
thread_local SentCall active_send;

bool reply_sent(u64 result) {
    if (active_send.flags != ismex_send) return false;
    QueueRequest reply{QueueOp::ReplySend};
    reply.msg.cookie = active_send.cookie;
    reply.msg.wparam = result;
    if (!ok(client().user_queue(reply).status)) return false;
    active_send.flags |= ismex_replied;
    return true;
}

NTSYS(NtUserReplyMessage) { return reply_sent(c.arg(0)); }

NTSYS(NtUserGetThreadState) {
    switch (c.arg32(0)) {
        case 0: return input_state(0);
        case 1: return input_state(2);
        case 2: return input_state(1);
        case 8: return active_send.flags; // InSendMessage[Ex]
        case 9: return message_time;
        case 0x0e: return attach_user_thread();
        default: return 0;
    }
}

u64 fail(u32 error, u64 result = 0) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return result;
}

u64 post(u32 tid, u32 message, u64 wparam, u64 lparam, u64 hwnd = 0) {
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

WindowReply lookup(u64 hwnd) {
    WindowRequest request{};
    request.op = WindowOp::Lookup;
    request.window.hwnd = hwnd;
    return client().window(request);
}

u64 receive(Call& c, bool blocking);
u64 poll_send(Call& c, u64 cookie, bool status_only);

// Get/Peek and synchronous send waits all run incoming sent messages. The
// continuation resumes the interrupted operation, never returning a sent MSG.
u64 dispatch_sent(Call& c, const PostedMessage& msg, u64 waiting, bool blocking, bool status_only = false) {
    return dispatch_sent_message(c, msg, [waiting, blocking, status_only](Call& call, u64) {
        return waiting ? poll_send(call, waiting, status_only) : receive(call, blocking);
    });
}

u64 poll_send(Call& c, u64 cookie, bool status_only) {
    QueueRequest poll{QueueOp::PollSend};
    poll.msg.cookie = cookie;
    for (;;) {
        int fd = -1;
        auto reply = client().user_queue(poll, &fd);
        if (!ok(reply.status)) return fail(reply.status == st::THREAD_IS_TERMINATING ? 1400 : 8);
        if (reply.result == 1) return status_only ? 1 : reply.msg.wparam;
        if (reply.result == 2) return dispatch_sent(c, reply.msg, cookie, false, status_only);
        auto result = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
        if (fd >= 0) ::close(fd);
        if (result) return 0;
    }
}

u64 control_color(Call& c, u64 owner, u64 hwnd, u64 dc, u32 message) {
    if (message < 0x132 || message > 0x138) return 0;
    auto child = lookup(hwnd);
    if (child.error) return 0;
    if (!owner) owner = child.window.parent;
    if (owner) {
        auto parent = lookup(owner);
        if (!parent.error && parent.window.tid == t_self->tid)
            return call_window_proc(c, parent.window, message, dc, hwnd,
                [dc, message](Call&, u64 brush) {
                    return brush ? brush : default_control_brush(dc, message);
                });
    }
    return default_control_brush(dc, message);
}

NTSYS(NtUserGetControlBrush) {
    return control_color(c, 0, c.arg(0), c.arg(1), c.arg32(2));
}

NTSYS(NtUserGetControlColor) {
    return control_color(c, c.arg(0), c.arg(1), c.arg(2), c.arg32(3));
}

u64 default_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp) {
    if (message >= 0x132 && message <= 0x138) return default_control_brush(wp, message);
    auto& vm = AddressSpace::get();
    switch (message) {
        case 0x20a: // WM_MOUSEWHEEL and WM_MOUSEHWHEEL retain screen coordinates.
        case 0x20e: {
            if (!window.parent) return 0;
            auto parent = lookup(window.parent);
            if (parent.error || parent.window.tid != t_self->tid) return 0;
            return call_window_proc(c, parent.window, message, wp, lp, [](Call&, u64 value) { return value; });
        }
        case 0x081: return 1; // WM_NCCREATE
        case 0x00f: return default_paint(c, window.hwnd);
        case 0x010: // WM_CLOSE
            destroy_window(c, window.hwnd);
            return 0;
        case 0x00e: return window.title.size();
        case 0x00d: { // WM_GETTEXT
            if (!wp) return 0;
            size_t n = std::min<size_t>(window.title.size(), wp - 1);
            if (!vm.writable(lp, (n + 1) * 2)) return fail(998);
            std::memcpy(gp<void>(lp), window.title.data(), n * 2);
            std::memset(gp<void>(lp + n * 2), 0, 2);
            return n;
        }
        case 0x00c: { // WM_SETTEXT
            WindowRequest req{};
            req.op = WindowOp::SetText;
            req.window.hwnd = window.hwnd;
            while (lp) {
                if (!vm.readable(lp, 2)) return fail(998);
                char16_t ch;
                std::memcpy(&ch, gp<void>(lp), 2);
                if (!ch) break;
                if (req.window.title.size() == 32767) return fail(87);
                req.window.title.push_back(ch);
                lp += 2;
            }
            auto reply = client().window(req);
            if (reply.error) return fail(reply.error);
            auto current = lookup(window.hwnd);
            if (!current.error) paint_frame(current.window);
            return 1;
        }
        default: return frame_proc(c, window, message, wp, lp);
    }
}

u64 send_remote(Call& c, u64 hwnd, u32 message, u64 wp, u64 lp, bool status_only) {
    QueueRequest send{QueueOp::Send};
    send.msg = {message, 0, wp, lp, hwnd};
    auto reply = client().user_queue(send);
    if (reply.status == st::NOT_SUPPORTED) return fail(50);
    if (!ok(reply.status)) return fail(reply.status == st::INSUFFICIENT_RESOURCES ? 8 : 1400);
    return poll_send(c, reply.msg.cookie, status_only);
}

NTSYS(NtUserMessageCall) {
    attach_user_thread();
    const u64 hwnd = c.arg(0), wp = c.arg(2), lp = c.arg(3);
    const u32 message = c.arg32(1), fn = c.arg32(5);
    // USER32 uses a private synchronous query for GetWindowLong[Ptr]W.
    if (fn == 0x2b1 && message == 0x5a && (lp == 1 || lp == 2) && c.arg(4)) {
        if (!AddressSpace::get().writable(c.arg(4), 4)) return fail(998);
        *gp<u32>(c.arg(4)) = 0;
        WindowRequest query{};
        query.op = WindowOp::GetLong;
        query.window.hwnd = hwnd;
        query.index = static_cast<i32>(wp);
        query.flags = lp == 2 ? 8 : 4;
        auto reply = client().window(query);
        return reply.error ? fail(reply.error) : reply.value;
    }
    auto target = lookup(hwnd);
    if (target.error) return fail(target.error);
    if (fn == 0x29e) return default_proc(c, target.window, message, wp, lp);
    if (fn != 0x2b1 && fn != 0x2b2) return fail(87);
    // Common controls send WM_CTLCOLOR* directly. An unhandled dialog
    // message needs the same default colors as a native control query.
    if (target.window.tid == t_self->tid && target.window.atom == 0x8002 &&
        message >= 0x132 && message <= 0x138)
        return call_window_proc(c, target.window, message, wp, lp, [wp, message](Call&, u64 brush) {
            return brush ? brush : default_control_brush(wp, message);
        });
    if (target.window.tid == t_self->tid)
        return call_window_proc(c, target.window, message, wp, lp, [](Call&, u64 value) { return value; });
    return send_remote(c, target.window.hwnd, message, wp, lp, false);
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
        if (reply.result == 2) return dispatch_sent(c, reply.msg, 0, blocking);
        if (reply.result) {
            auto& m = reply.msg;
            input_message(m);
            // Nonclient updates are sent, not posted. Let the guest override
            // the standard frame before resuming the interrupted message pump.
            if ((blocking || (request.flags & 1)) && (m.message == 0x85 || m.message == 0xa1 || m.message == 0xa3)) {
                auto target = lookup(m.hwnd);
                if (target.error) continue;
                return call_window_proc(c, target.window, m.message, m.wparam, m.lparam,
                                        [blocking](Call& next, u64) { return receive(next, blocking); });
            }
            const GuestMsg msg{m.hwnd, m.message, 0, m.wparam, m.lparam, m.time, 0, 0, 0};
            if (!AddressSpace::get().writable(c.arg(0), sizeof(msg))) return fail(998, error);
            std::memcpy(gp<void>(c.arg(0)), &msg, sizeof(msg));
            message_time = m.time;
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

NTSYS(NtGdiInit2) {
    return init_gdi();
}

}  // namespace

u64 dispatch_sent_message(Call& c, const PostedMessage& msg, WindowCompletion done) {
    auto target = lookup(msg.hwnd);
    auto complete = [previous = active_send, done = std::move(done)](Call& call, u64 result) {
        reply_sent(result);
        active_send = previous;
        return done(call, result);
    };
    active_send = {msg.cookie, ismex_send};
    if (target.error || target.window.tid != t_self->tid) return complete(c, 0);
    return call_window_proc(c, target.window, msg.message, msg.wparam, msg.lparam, complete);
}

u64 send_paint(Call& c, u64 hwnd) {
    attach_user_thread();
    auto target = lookup(hwnd);
    if (target.error) return fail(target.error);
    if (target.window.tid != t_self->tid)
        return send_remote(c, target.window.hwnd, 0x0f, 0, 0, true);
    return call_window_proc(c, target.window, 0x0f, 0, 0, [](Call&, u64) { return 1; });
}

}  // namespace nt
