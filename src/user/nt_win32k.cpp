#include <unistd.h>
#include "kernel_client.hpp"
#include "user_wait.hpp"
#include "boot.hpp"
#include "csr.hpp"
#include "syscall.hpp"
#include "gdi.hpp"
#include "vm.hpp"
#include "window_call.hpp"
#include "window_class.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "menu.hpp"
#include "scroll_input.hpp"

namespace nt {
u64 input_state(u32 index);
u32 accelerator_modifiers();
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
thread_local u32 message_pos;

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
NTSYS(NtUserGetMessagePos) { return message_pos; }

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

WindowReply lookup(u64 hwnd, u32 flags = 0) {
    WindowRequest request{};
    request.op = WindowOp::Lookup;
    request.window.hwnd = hwnd;
    request.flags = flags;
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

u64 send_remote(Call& c, u64 hwnd, u32 message, u64 wp, u64 lp, bool status_only);

// A bare Alt or F10 activates on release. A chord must disarm it even if
// the application consumes the second key before dispatching it.
thread_local u32 pending_menu_key;

const WindowInfo* key_owner(const WindowInfo& window, WindowReply& parent) {
    const WindowInfo* owner = &window;
    // Stop at an owned popup: its owner must not receive its system keys.
    while (owner->parent && (owner->style & 0xc0000000u) == 0x40000000u) {
        parent = lookup(owner->parent);
        if (parent.error) return nullptr;
        owner = &parent.window;
    }
    return owner;
}

u64 keyboard_menu(Call& c, const WindowInfo& window, u32 key) {
    WindowReply parent;
    auto owner = key_owner(window, parent);
    if (!owner) return 0;
    if (!has_menu(*owner) || (owner->style & 0x08000000)) return 0;
    if (owner->tid != t_self->tid) return send_remote(c, owner->hwnd, 0x112, 0xf100, key, false);
    return open_menu(c, *owner, owner->x + frame_insets(*owner).left, key);
}

u64 context_menu(Call& c, const WindowInfo& window, u64 point) {
    pending_menu_key = 0;
    return call_window_proc(c, window, 0x7b, window.hwnd, point, [](Call&, u64) -> u64 { return 0; });
}

u64 default_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp) {
    if (message >= 0x132 && message <= 0x138) return default_control_brush(wp, message);
    auto& vm = AddressSpace::get();
    switch (message) {
        case 0x55: // WM_NOTIFYFORMAT: NF_QUERY for a Unicode parent
            return lp == 3 ? 2 : 0; // NFR_UNICODE
        case 0x100: // WM_KEYDOWN
        case 0x104: { // WM_SYSKEYDOWN
            if ((lp & (1u << 30)) && wp == pending_menu_key) return 0;
            pending_menu_key = 0;
            if (lp & (1u << 30)) return 0;
            if (message == 0x104 && wp == 0x73 && (lp & (1u << 29))) { // Alt+F4
                WindowReply parent;
                auto owner = key_owner(window, parent);
                if (owner && !(owner->class_style & 0x200) && !(owner->style & 0x08000000))
                    post(owner->tid, 0x112, 0xf060, 0, owner->hwnd); // SC_CLOSE, unless CS_NOCLOSE
                return 0;
            }
            if (wp == 0x79) { // VK_F10
                auto mods = accelerator_modifiers();
                if (mods == 4) return context_menu(c, window, UINT64_MAX);
                if (!mods && !(lp & (1u << 29))) pending_menu_key = wp;
            } else if (wp == 0x12 && message == 0x104 && !(accelerator_modifiers() & 8)) {
                pending_menu_key = wp;
            }
            return 0;
        }
        case 0x101: // WM_KEYUP
        case 0x105: // WM_SYSKEYUP
            if (wp == 0x5d) return context_menu(c, window, UINT64_MAX); // VK_APPS
            if (pending_menu_key && wp == pending_menu_key) {
                pending_menu_key = 0;
                return keyboard_menu(c, window, menu_bar_key);
            }
            return 0;
        case 0x106: // WM_SYSCHAR: XKB has already translated the mnemonic.
            pending_menu_key = 0;
            if (wp > ' ' && wp < menu_bar_key) return keyboard_menu(c, window, wp);
            return 0;
        case 0x205: { // WM_RBUTTONUP: lookup requested screen coordinates below.
            auto frame = frame_insets(window);
            u16 x = i64(window.x) + frame.left + i16(lp);
            u16 y = i64(window.y) + frame.top + i16(lp >> 16);
            return context_menu(c, window, x | (u32(y) << 16));
        }
        case 0xa5: // WM_NCRBUTTONUP already uses screen coordinates.
            return context_menu(c, window, lp);
        case 0x7b: // WM_CONTEXTMENU preserves the original target and screen point.
            if ((window.style & 0xc0000000u) != 0x40000000u) return 0;
            [[fallthrough]];
        case 0x20a: // WM_MOUSEWHEEL and WM_MOUSEHWHEEL retain screen coordinates.
        case 0x20e: {
            if (!window.parent) return 0;
            auto parent = lookup(window.parent);
            if (parent.error) return 0;
            if (parent.window.tid != t_self->tid)
                return message == 0x7b ? send_remote(c, window.parent, message, wp, lp, false) : 0;
            return call_window_proc(c, parent.window, message, wp, lp, [](Call&, u64 value) { return value; });
        }
        case 0x081: return 1; // WM_NCCREATE
        case 0x00f: return default_paint(c, window.hwnd);
        case 0x014: { // WM_ERASEBKGND
            auto cls = find_window_class(window.class_name, window.atom, window.class_instance);
            return cls && erase_background(wp, cls->background);
        }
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
    auto target = lookup(hwnd, fn == 0x29e && message == 0x205 ? 2 : 0);
    if (target.error) return fail(target.error);
    // Same-thread callbacks consume wide strings. Keep the translated
    // buffer on the guest stack until the receiving procedure returns.
    bool control = target.window.atom >= 0xc000 && target.window.atom <= 0xc007;
    if (c.flag(6) && lp && (fn == 0x29e || (control && target.window.tid == t_self->tid && fn == 0x2b1))) {
        auto style = target.window.style;
        bool combo = message == 0x143 && (!(style & 0x30) || (style & 0x200));
        bool list = message == 0x180 && (!(style & 0x30) || (style & 0x40));
        bool output = message == 0xd && wp;
        if (message == 0xc || output || (fn != 0x29e && (combo || list))) {
            auto& vm = AddressSpace::get();
            u64 count = std::min<u64>(wp, 32768);
            if (output) {
                if (!vm.writable(lp, count)) return fail(998);
            } else {
                for (count = 0; ; ) {
                    if (count == 32768) return fail(87);
                    if (!vm.readable(lp + count, 1)) return fail(998);
                    if (!*gp<u8>(lp + count++)) break;
                }
            }
            auto rsp = c.rsp();
            auto buf = align_down(rsp - count * 2, 16);
            if (!vm.writable(buf, count * 2)) return fail(1001);
            if (!output) std::copy_n(gp<u8>(lp), count, gp<char16_t>(buf));
            auto finish = [=](Call& next, u64 result) -> u64 {
                next.reg(REG_RSP) = rsp;
                if (!output) return result;
                auto n = std::min(result, count - 1);
                if (!AddressSpace::get().writable(lp, n + 1)) return fail(998);
                for (u64 i = 0; i < n; ++i) {
                    auto ch = gp<char16_t>(buf)[i];
                    gp<u8>(lp)[i] = ch <= 255 ? ch : '?';
                }
                gp<u8>(lp)[n] = 0;
                return n;
            };
            c.reg(REG_RSP) = buf;
            auto param = output ? count : wp;
            if (fn == 0x29e) return finish(c, default_proc(c, target.window, message, param, buf));
            return call_window_proc(c, target.window, message, param, buf, finish);
        }
    }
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
            if ((blocking || (request.flags & 1)) &&
                (m.message == 8 || ((m.message == 0x100 || m.message == 0x104) && m.wparam != pending_menu_key)))
                pending_menu_key = 0;
            if ((blocking || (request.flags & 1)) && scroll_mouse(m)) {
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
            if ((blocking || (request.flags & 1)) && (m.message == 0x85 || m.message == 0xa1 || m.message == 0xa3)) {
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
