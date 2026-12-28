#include <unistd.h>
#include "kernel_client.hpp"
#include "user_wait.hpp"
#include "boot.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "window_call.hpp"

namespace nt {
namespace {

// USER32 consults Win32ThreadInfo even in console processes. The thread can
// have an identity before its first queue operation; don't allocate it here.
u64 attach_user_thread() {
    auto& info = *gp<u64>(t_self->teb + 0x78);
    if (!info) info = t_self->teb + 0x800;
    return info;
}

thread_local u32 message_time;
thread_local unsigned send_depth;

NTSYS(NtUserGetThreadState) {
    switch (c.arg32(0)) {
        case 8: return send_depth != 0; // InSendMessage[Ex]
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
u64 poll_send(Call& c, u64 cookie);

// Get/Peek and synchronous send waits all run incoming sent messages. The
// continuation resumes the interrupted operation, never returning a sent MSG.
u64 dispatch_sent(Call& c, const PostedMessage& msg, u64 waiting, bool blocking) {
    auto target = lookup(msg.hwnd);
    ++send_depth;
    auto complete = [cookie = msg.cookie, waiting, blocking](Call& call, u64 result) {
        --send_depth;
        QueueRequest reply{QueueOp::ReplySend};
        reply.msg.cookie = cookie;
        reply.msg.wparam = result;
        client().user_queue(reply);
        return waiting ? poll_send(call, waiting) : receive(call, blocking);
    };
    if (target.error || target.window.tid != t_self->tid) return complete(c, 0);
    return call_window_proc(c, target.window, msg.message, msg.wparam, msg.lparam, complete);
}

u64 poll_send(Call& c, u64 cookie) {
    QueueRequest poll{QueueOp::PollSend};
    poll.msg.cookie = cookie;
    for (;;) {
        int fd = -1;
        auto reply = client().user_queue(poll, &fd);
        if (!ok(reply.status)) return fail(reply.status == st::THREAD_IS_TERMINATING ? 1400 : 8);
        if (reply.result == 1) return reply.msg.wparam;
        if (reply.result == 2) return dispatch_sent(c, reply.msg, cookie, false);
        auto result = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
        if (fd >= 0) ::close(fd);
        if (result) return 0;
    }
}

u64 default_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp) {
    auto& vm = AddressSpace::get();
    switch (message) {
        case 0x081: return 1; // WM_NCCREATE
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
            return reply.error ? fail(reply.error) : 1;
        }
        default: return 0;
    }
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
    if (target.window.tid == t_self->tid)
        return call_window_proc(c, target.window, message, wp, lp, [](Call&, u64 value) { return value; });
    QueueRequest send{QueueOp::Send};
    send.msg = {message, 0, wp, lp, target.window.hwnd};
    auto reply = client().user_queue(send);
    if (reply.status == st::NOT_SUPPORTED) return fail(50);
    if (!ok(reply.status)) return fail(reply.status == st::INSUFFICIENT_RESOURCES ? 8 : 1400);
    return poll_send(c, reply.msg.cookie);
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
    // gdi32full requires DC_BRUSH and DC_PEN even for non-graphical processes.
    auto& table = *gp<u64>(process().peb + 0xf8);  // PEB.GdiSharedHandleTable
    if (!table) {
        // GDI_SHARED_MEMORY includes session metadata after the handle entries.
        // Win11 gdi32full reads the batch configuration at offset 0x180094.
        constexpr u64 entries = 0x10000 * 0x18;
        u64 addr = 0, bytes = entries + kPage;
        auto& vm = AddressSpace::get();
        if (!ok(vm.allocate(addr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        auto stock = [addr](u32 id, u16 type) {
            // Stock bit and full object type form the handle's upper word.
            u16 unique = 0x80 | type;
            u64 entry = addr + id * 0x18;
            *gp<u16>(entry + 0xc) = unique;
            *gp<u8>(entry + 0xe) = type & 0x1f;
            *gp<u64>(addr + entries + 0xb0 + id * 8) = (u64(unique) << 16) | id;
        };
        stock(18, 0x10);  // DC_BRUSH
        stock(19, 0x30);  // DC_PEN
        u32 old;
        if (!ok(vm.protect(addr, bytes, PAGE_READONLY, old))) {
            bytes = 0;
            vm.free(addr, bytes, MEM_RELEASE);
            return 0;
        }
        table = addr;
    }
    return table;
}

}  // namespace

}  // namespace nt
