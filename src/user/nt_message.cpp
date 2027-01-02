#include "abi/callbacks.hpp"
#include "abi/user_shared.hpp"
#include "user/user_view.hpp"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include "callback.hpp"
#include "dpi.hpp"
#include "user_wait.hpp"
#include "message_internal.hpp"
#include "user_thread.hpp"
#include "vm.hpp"
#include "gdi/gdi.hpp"

namespace nt {
namespace messages {
namespace {

constexpr u32 ismex_send = 1, ismex_replied = 8;
struct SentCall {
    u64 cookie;
    u32 flags;
};
thread_local SentCall active_send;

// SENDASYNCPROC has the same four arguments as a DWORD window message.
// Keep the procedure and dwData on the issuing thread through dispatch.
struct SendCallback {
    u64 hwnd;
    u32 message, padding;
    u64 data, result, extra, procedure;
};
static_assert(sizeof(SendCallback) == 0x30);
thread_local std::map<u64, SendCallback> callbacks;

u64 run_callback(Call& c, SendCallback packet, u64 result, WindowCompletion done) {
    packet.result = result;
    auto finish = [done](Call& next, NTSTATUS, u64, u32) { return done(next, 0); };
    if (ok(dispatch_user_callback(c, callback_slot::FnDword, &packet, sizeof(packet), std::move(finish)))) return 0;
    return done(c, 0);
}

u64 send_async(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp, bool callback) {
    SendCallback packet{w.hwnd, message, 0, 0, 0, 0, 0};
    if (callback) {
        if (!AddressSpace::get().readable(c.arg(4), 16)) return fail(998);
        std::memcpy(&packet.procedure, gp<void>(c.arg(4)), sizeof(u64));
        std::memcpy(&packet.data, gp<void>(c.arg(4) + 8), sizeof(u64));
        if (!packet.procedure) return fail(87);
    }
    if (w.tid == t_self->tid) {
        auto success = [](Call&, u64) -> u64 { return 1; };
        return call_window_proc(c, w, message, wp, lp, [packet, success](Call& next, u64 result) -> u64 {
            return packet.procedure ? run_callback(next, packet, result, success) : 1;
        });
    }
    QueueRequest send{QueueOp::Send};
    send.flags = callback ? QueueRequest::callback : QueueRequest::notify;
    send.msg = {message, 0, wp, lp, w.hwnd};
    if (callback && callbacks.size() >= 10000) return fail(1816);
    auto reply = client().user_queue(send);
    if (reply.status == st::NOT_SUPPORTED) return fail(1159); // ERROR_MESSAGE_SYNC_ONLY
    if (!ok(reply.status)) return fail(reply.status == st::INSUFFICIENT_RESOURCES ? 1816 : 1400);
    if (callback) callbacks.emplace(reply.msg.cookie, packet);
    return 1;
}

bool reply_sent(u64 result, bool returning = false) {
    if (active_send.flags != ismex_send && !(returning && active_send.flags == QueueRequest::callback)) return false;
    QueueRequest reply{QueueOp::ReplySend};
    reply.msg.cookie = active_send.cookie;
    reply.msg.wparam = result;
    if (!ok(client().user_queue(reply).status)) return false;
    active_send.flags |= ismex_replied;
    return true;
}

NTSYS(NtUserReplyMessage) { return reply_sent(c.arg(0)); }

using SendClock = std::chrono::steady_clock;
struct SendWait {
    u32 flags = 0;
    SendClock::time_point deadline = SendClock::time_point::max();
};

u64 poll_send(Call& c, u64 cookie, bool status_only, WindowCompletion done, SendWait wait) {
    QueueRequest poll{QueueOp::PollSend};
    poll.msg.cookie = cookie;
    for (;;) {
        using namespace std::chrono;
        auto now = SendClock::now();
        poll.flags = wait.flags;
        if (now >= wait.deadline) poll.flags |= QueueRequest::expired;
        int fd = -1;
        auto reply = client().user_queue(poll, &fd);
        if (reply.status == st::IO_TIMEOUT) return fail(1460); // ERROR_TIMEOUT
        if (!ok(reply.status)) return fail(reply.status == st::THREAD_IS_TERMINATING ? 1400 : 8);
        if (reply.result == 1) {
            if (done) return done(c, reply.msg.wparam);
            return status_only ? 1 : reply.msg.wparam;
        }
        if (reply.result)
            return dispatch_sent_message(c, reply, [cookie, status_only, wait, done = std::move(done)](Call& next, u64) mutable {
                return poll_send(next, cookie, status_only, std::move(done), wait);
            });
        // A responsive receiver may extend the deadline. Only poll for hung
        // transitions when requested; normal sends sleep until an actual event.
        u32 timeout = UINT32_MAX;
        if (poll.flags & QueueRequest::expired) timeout = 1000;
        else if (wait.deadline != SendClock::time_point::max())
            timeout = std::max<i64>(0, ceil<milliseconds>(wait.deadline - SendClock::now()).count());
        if (wait.flags & QueueRequest::abort_hung) timeout = std::min(timeout, 1000u);
        auto status = wait_user_messages(c, 0, 0, timeout, 0, fd);
        if (status && status != st::TIMEOUT) {
            poll.flags = QueueRequest::cancel;
            client().user_queue(poll);
            return 0;
        }
    }
}

u64 send_wait(Call& c, u64 hwnd, u32 message, u64 wp, u64 lp, bool status_only, WindowCompletion done, SendWait wait) {
    QueueRequest send{QueueOp::Send};
    send.msg = {message, 0, wp, lp, hwnd};
    auto reply = client().user_queue(send);
    if (reply.status == st::NOT_SUPPORTED) return fail(50);
    if (!ok(reply.status)) return fail(reply.status == st::INSUFFICIENT_RESOURCES ? 8 : 1400);
    return poll_send(c, reply.msg.cookie, status_only, std::move(done), wait);
}

// USER32!SendMessageTimeoutA/W reads the success flag independently of
// the pointer-sized WndProc result. Same-thread sends never time out.
struct TimeoutParams {
    u32 flags, milliseconds;
    u64 success, result;
};
static_assert(sizeof(TimeoutParams) == 24 && offsetof(TimeoutParams, success) == 8);

u64 send_timeout(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp) {
    auto address = c.arg(4);
    auto& vm = AddressSpace::get();
    if (!vm.readable(address, sizeof(TimeoutParams)) || !vm.writable(address, sizeof(TimeoutParams))) return fail(998);
    TimeoutParams params;
    std::memcpy(&params, gp<void>(address), sizeof(params));
    if (params.flags & ~0x7fu) return fail(87);
    auto finish = [address, hwnd = w.hwnd, flags = params.flags](Call&, u64 value) -> u64 {
        if ((flags & QueueRequest::error_on_exit) && lookup(hwnd).error) return fail(1400);
        if (!AddressSpace::get().writable(address, sizeof(TimeoutParams))) return fail(998);
        const u64 output[] = {1, value};
        std::memcpy(gp<void>(address + offsetof(TimeoutParams, success)), output, sizeof(output));
        return value;
    };
    if (w.tid == t_self->tid) return call_window_proc(c, w, message, wp, lp, finish);
    SendWait wait{params.flags};
    if (params.milliseconds != UINT32_MAX)
        wait.deadline = SendClock::now() + std::chrono::milliseconds(params.milliseconds);
    return send_wait(c, w.hwnd, message, wp, lp, false, finish, wait);
}

}  // namespace

u64 send_remote(Call& c, u64 hwnd, u32 message, u64 wp, u64 lp, bool status_only, WindowCompletion done) {
    return send_wait(c, hwnd, message, wp, lp, status_only, std::move(done), {});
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
    auto& w = target.window;
    const bool call_proc = fn == 0x2b4; // FNID_CALLWNDPROC, fifth argument is the CPD token
    if (call_proc) {
        auto shared = user_view();
        auto index = u16(c.arg(4));
        if (!shared || (c.arg32(4) >> 16) != 0xffff || w.pid != process().pid) return fail(6);
        auto& entry = shared->entries[index];
        auto state = __atomic_load_n(&entry.state, __ATOMIC_ACQUIRE);
        if ((state & 0xffff) != UserShared::callproc_type || entry.desktop != w.pid) return fail(6);
        auto saved = shared->callprocs[index];
        if (saved.hwnd != hwnd || saved.handle != ((state & 0xffff0000u) | index) ||
            __atomic_load_n(&entry.state, __ATOMIC_ACQUIRE) != state) return fail(6);
        w.proc = saved.proc;
    }
    bool control = w.fnid || w.common_control;
    if (c.flag(6) && lp && (call_proc || fn == 0x29e || (control && w.tid == t_self->tid && fn == 0x2b1))) {
        auto style = target.window.style;
        bool combo = message == 0x143 && w.atom == 0xc005 && (!(style & 0x30) || (style & 0x200));
        bool list = message == 0x180 && (w.atom == 0xc003 || w.atom == 0xc007) &&
                    (!(style & 0x30) || (style & 0x40));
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
    if (call_proc) return call_window_proc(c, w, message, wp, lp, [](Call&, u64 result) { return result; });
    if (fn == 0x2b7 || fn == 0x2b8) return send_async(c, w, message, wp, lp, fn == 0x2b8);
    if (fn == 0x2b3) return send_timeout(c, w, message, wp, lp);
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
}  // namespace messages

u32 sent_message_flags() { return messages::active_send.flags; }

u64 dispatch_sent_message(Call& c, const QueueReply& reply, WindowCompletion done) {
    if (reply.result == QueueReply::win_event) {
        // Out-of-context hooks run on the installing thread, outside any
        // SendMessage transaction. Resume the interrupted pump on return.
        auto finish = [done](Call& next, NTSTATUS, u64, u32) { return done(next, 0); };
        if (ok(dispatch_user_callback(c, callback_slot::WinEvent, &reply.event, sizeof(reply.event), std::move(finish)))) return 0;
        return done(c, 0);
    }
    const auto& msg = reply.msg;
    if (reply.result == QueueReply::callback_result) {
        auto node = messages::callbacks.extract(msg.cookie);
        if (node.empty()) return done(c, 0);
        return messages::run_callback(c, node.mapped(), msg.wparam, std::move(done));
    }
    auto target = messages::lookup(msg.hwnd);
    // Build pointer-bearing server notifications on the receiving guest's stack.
    if (!msg.cookie) {
        if (target.error) return done(c, 0);
        const auto& w = target.window;
        if (msg.message == 0x47)
            return notify_host_position(c, w, msg.wparam, msg.lparam, std::move(done));
        if (msg.message != 0x2e0) return call_window_proc(c, w, msg.message, 0, 0, std::move(done));
        const u64 rsp = c.rsp(), ptr = align_down(rsp - sizeof(WindowRect), 16);
        if (!AddressSpace::get().writable(ptr, sizeof(WindowRect))) return done(c, 0);
        const auto dpi = u16(msg.wparam);
        auto scale = [&](i32 n) { return monitor_edge(n, msg.lparam, dpi); };
        auto rect = gp<WindowRect>(ptr);
        *rect = {w.x, w.y, i32(i64(w.x) + scale(w.width)), i32(i64(w.y) + scale(w.height))};
        c.reg(REG_RSP) = ptr;
        return call_window_proc(c, w, msg.message, msg.wparam, ptr,
            [rsp, done = std::move(done)](Call& next, u64 result) {
                next.reg(REG_RSP) = rsp;
                return done(next, result);
            });
    }
    auto complete = [previous = messages::active_send, done = std::move(done)](Call& call, u64 result) {
        messages::reply_sent(result, true);
        messages::active_send = previous;
        return done(call, result);
    };
    auto flags = reply.result == QueueReply::notify ? QueueRequest::notify :
                 reply.result == QueueReply::callback ? QueueRequest::callback : messages::ismex_send;
    messages::active_send = {msg.cookie, flags};
    if (target.error || target.window.tid != t_self->tid) return complete(c, 0);
    return call_window_proc(c, target.window, msg.message, msg.wparam, msg.lparam, complete);
}

u64 send_paint(Call& c, u64 hwnd) {
    attach_user_thread();
    auto target = messages::lookup(hwnd);
    if (target.error) return messages::fail(target.error);
    if (target.window.tid != t_self->tid)
        return messages::send_remote(c, target.window.hwnd, 0x0f, 0, 0, true);
    return call_window_proc(c, target.window, 0x0f, 0, 0, [](Call&, u64) { return 1; });
}

}  // namespace nt
