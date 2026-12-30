#include "abi/callbacks.hpp"
#include <algorithm>
#include <unistd.h>
#include "callback.hpp"
#include "dpi.hpp"
#include "user_wait.hpp"
#include "message_internal.hpp"
#include "user_thread.hpp"
#include "vm.hpp"
#include "gdi/gdi.hpp"
#include "image.hpp"

namespace nt {
namespace messages {
namespace {

constexpr u32 ismex_send = 1, ismex_replied = 8;
struct SentCall {
    u64 cookie;
    u32 flags;
};
thread_local SentCall active_send;

// Guest-only callback. Keep indices of strips previously loaded by CreateToolbarEx.
__attribute__((ms_abi, no_stack_protector))
u64 resize_toolbar(u64 list, u32 size, u64 query, u64 get_size) {
    using Query = i32 (__attribute__((ms_abi)) *)(u64, const u32*, void*);
    using Size = int (__attribute__((ms_abi)) *)(u64, int*, int*);
    using Resize = i32 (__attribute__((ms_abi)) *)(void*, int, int);
    using Release = u32 (__attribute__((ms_abi)) *)(void*);
    int width, height;
    if (!reinterpret_cast<Size>(get_size)(list, &width, &height) || width != 16 || height != 16) return 0;
    const u32 iid[] = {0x192b9d83, 0x457b50fc, 0x822ba090, 0xe1dab5a8}; // IID_IImageList2
    void** images;
    if (reinterpret_cast<Query>(query)(list, iid, &images) < 0) return 0;
    auto methods = static_cast<void**>(*images);
    auto status = reinterpret_cast<Resize>(methods[32])(images, size, size);
    reinterpret_cast<Release>(methods[2])(images);
    return status >= 0;
}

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

u64 poll_send(Call& c, u64 cookie, bool status_only) {
    QueueRequest poll{QueueOp::PollSend};
    poll.msg.cookie = cookie;
    for (;;) {
        int fd = -1;
        auto reply = client().user_queue(poll, &fd);
        if (!ok(reply.status)) return fail(reply.status == st::THREAD_IS_TERMINATING ? 1400 : 8);
        if (reply.result == 1) return status_only ? 1 : reply.msg.wparam;
        if (reply.result)
            return dispatch_sent_message(c, reply, [cookie, status_only](Call& next, u64) {
                return poll_send(next, cookie, status_only);
            });
        auto result = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
        if (fd >= 0) ::close(fd);
        if (result) return 0;
    }
}

}  // namespace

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
    if (message == 0x4e && fn == 0x2b1 && target.window.tid == t_self->tid &&
        target.window.class_name == u"SHELLDLL_DefView" && AddressSpace::get().readable(lp, 20) &&
        *gp<i32>(lp + 16) == -109) return icon_drag(c, target.window, wp, lp);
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
    // Upgrade small stock bitmaps only; never reinterpret application bitmaps.
    if (message == 0x413 && target.window.tid == t_self->tid && target.window.dpi >= 144 &&
        upcase(target.window.class_name) == u"TOOLBARWINDOW32") {
        auto& vm = AddressSpace::get();
        auto module = vm.section_at(target.window.class_instance);
        struct Bitmap { u64 instance, id; };
        if (module && module->nt_path == common_controls_path() && vm.readable(lp, sizeof(Bitmap))) {
            Bitmap bitmap;
            std::memcpy(&bitmap, gp<void>(lp), sizeof(bitmap));
            if (bitmap.instance == UINT64_MAX && (bitmap.id == 0 || bitmap.id == 4 || bitmap.id == 8)) {
                auto query = pe_export(target.window.class_instance, "HIMAGELIST_QueryInterface");
                auto get_size = pe_export(target.window.class_instance, "ImageList_GetIconSize");
                if (query && get_size) return call_window_proc(c, target.window, message, wp, lp,
                    [w = target.window, query, get_size](Call& next, u64 index) -> u64 {
                        if (i32(index) < 0) return index;
                        return call_window_proc(next, w, 0x431, 0, 0, // TB_GETIMAGELIST
                            [=](Call& c, u64 list) -> u64 {
                                if (!list) return index;
                                auto entry = w;
                                entry.hwnd = list;
                                entry.proc = reinterpret_cast<u64>(resize_toolbar);
                                u32 size = (16 * w.dpi + 48) / 96;
                                return call_window_proc(c, entry, size, query, get_size,
                                    [=](Call& next, u64 resized) -> u64 {
                                        if (!resized) return index;
                                        // TB_SETBITMAPSIZE reloads the strips at the wrong stride.
                                        return call_window_proc(next, w, 0x430, 0, list,
                                            [index](Call&, u64) { return index; });
                                    });
                            });
                    });
            }
        }
    }
    if (message == 0x110 && target.window.atom == 0x8002 && target.window.tid == t_self->tid)
        return initialize_dialog(c, target.window, wp, lp);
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
    auto target = messages::lookup(msg.hwnd);
    // Server-originated DPI notifications have no waiting sender. Never put
    // a pointer on the wire: build a separate RECT for each nested callback.
    if (!msg.cookie) {
        if (target.error) return done(c, 0);
        const auto& w = target.window;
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
        messages::reply_sent(result);
        messages::active_send = previous;
        return done(call, result);
    };
    messages::active_send = {msg.cookie, messages::ismex_send};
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
