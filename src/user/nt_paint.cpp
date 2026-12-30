#include "abi/environment.hpp"
#include <algorithm>
#include "frame_geometry.hpp"
#include "boot.hpp"
#include "gdi/gdi.hpp"
#include "kernel_client.hpp"
#include "vm.hpp"
#include "window_call.hpp"
#include "shell_view.hpp"
#include "scroll.hpp"

namespace nt {
namespace {
struct Rect { i32 left, top, right, bottom; };
struct PaintStruct {
    u64 dc;
    u32 erase;
    Rect rect;
    u32 restore, update;
    u8 reserved[32];
};
static_assert(sizeof(PaintStruct) == 72 && offsetof(PaintStruct, rect) == 12);
constexpr u32 invalidate = 1, erase = 4, validate = 8, update_now = 0x100, erase_now = 0x200;
thread_local u64 serial;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

u64 pack(i32 x, i32 y) { return u32(x) | (u64(u32(y)) << 32); }

Rect unpack(const PostedMessage& msg) {
    return {i32(msg.wparam), i32(msg.wparam >> 32), i32(msg.lparam), i32(msg.lparam >> 32)};
}

QueueReply region(u64 hwnd, QueueOp op, u32 flags = 0) {
    QueueRequest request{op};
    request.msg.hwnd = hwnd;
    request.flags = flags;
    return client().user_queue(request);
}

u64 redraw(Call& c, u64 hwnd, u64 ptr, u32 flags) {
    QueueRequest req{flags & validate ? QueueOp::Validate : QueueOp::Invalidate};
    req.msg.hwnd = hwnd;
    req.flags = flags;
    if (ptr) {
        Rect r;
        if (!AddressSpace::get().readable(ptr, sizeof(r))) return fail(998);
        std::memcpy(&r, gp<void>(ptr), sizeof(r));
        req.first = 1;
        req.msg.wparam = pack(r.left, r.top);
        req.msg.lparam = pack(r.right, r.bottom);
    }
    if ((flags & 0x3f) || !(flags & update_now)) {
        if (!ok(client().user_queue(req).status)) return fail(1400);
    }
    if (!(flags & (update_now | erase_now))) return 1;
    auto reply = region(hwnd, QueueOp::UpdateRegion, flags);
    if (!ok(reply.status)) return fail(1400);
    if (reply.msg.message & 2) {
        WindowRequest lookup{WindowOp::Lookup};
        lookup.window.hwnd = reply.msg.hwnd;
        auto target = client().window(lookup);
        if (target.error) return fail(target.error);
        return call_window_proc(c, target.window, 0x85, 1, 0, [hwnd, flags](Call& next, u64) -> u64 {
            if (!(flags & update_now)) return 1;
            auto pending = region(hwnd, QueueOp::UpdateRegion);
            return pending.result ? send_paint(next, pending.msg.hwnd) : 1;
        });
    }
    if (!(flags & update_now)) return 1;
    return reply.result ? send_paint(c, reply.msg.hwnd) : 1;
}

NTSYS(NtUserInvalidateRect) {
    return redraw(c, c.arg(0), c.arg(1), invalidate | (c.arg32(2) ? erase : 0));
}
NTSYS(NtUserValidateRect) { return redraw(c, c.arg(0), c.arg(1), validate); }
NTSYS(NtUserUpdateWindow) { return redraw(c, c.arg(0), 0, update_now); }
NTSYS(NtUserRedrawWindow) {
    if (c.arg(2)) return fail(50); // HRGN is not a client RECT.
    return redraw(c, c.arg(0), c.arg(1), c.arg32(3));
}

NTSYS(NtUserScrollWindowEx) {
    // Repaint the affected area instead of retaining pixels from stale rows.
    WindowRequest lookup{WindowOp::Lookup};
    lookup.window.hwnd = c.arg(0);
    auto target = client().window(lookup);
    if (target.error) return fail(target.error);
    auto& w = target.window;
    auto f = frame_insets(w);
    Rect r{0, 0, w.width - f.left - f.right, w.height - f.top - f.bottom};
    auto& vm = AddressSpace::get();
    for (auto ptr : {c.arg(3), c.arg(4)}) {
        if (!ptr) continue;
        if (!vm.readable(ptr, sizeof(Rect))) return fail(998);
        auto clip = *gp<Rect>(ptr);
        r.left = std::max(r.left, clip.left);
        r.top = std::max(r.top, clip.top);
        r.right = std::min(r.right, clip.right);
        r.bottom = std::min(r.bottom, clip.bottom);
    }
    if ((!c.arg32(1) && !c.arg32(2)) || r.left >= r.right || r.top >= r.bottom) r = {};
    if (c.arg(6) && !vm.writable(c.arg(6), sizeof(r))) return fail(998);
    if (c.arg(5) && !set_update_region(c.arg(5), r.left, r.top, r.right, r.bottom)) return fail(6);
    if (c.arg(6)) *gp<Rect>(c.arg(6)) = r;
    if (!r.right) return 1; // NULLREGION
    QueueRequest req{QueueOp::Invalidate};
    req.msg.hwnd = w.hwnd;
    req.first = 1;
    req.msg.wparam = pack(r.left, r.top);
    req.msg.lparam = pack(r.right, r.bottom);
    req.flags = invalidate | ((c.arg32(7) & 4) ? erase : 0);
    return ok(client().user_queue(req).status) ? 2 : fail(1400);
}

NTSYS(NtUserGetUpdateRect) {
    auto reply = region(c.arg(0), QueueOp::UpdateRegion);
    if (!ok(reply.status)) return fail(1400);
    auto rect = unpack(reply.msg);
    if (auto ptr = c.arg(1)) {
        if (!AddressSpace::get().writable(ptr, sizeof(rect))) return fail(998);
        std::memcpy(gp<void>(ptr), &rect, sizeof(rect));
    }
    return rect.right > rect.left && rect.bottom > rect.top;
}

u64 finish_begin(u64 ptr, PaintStruct ps) {
    if (!ptr) {
        release_dc(ps.dc, true);
        return 0;
    }
    if (!AddressSpace::get().writable(ptr, sizeof(ps))) {
        release_dc(ps.dc);
        return fail(998);
    }
    std::memcpy(gp<void>(ptr), &ps, sizeof(ps));
    return ps.dc;
}

u64 begin(Call& c, u64 hwnd, u64 ptr) {
    WindowRequest lookup{WindowOp::Lookup};
    lookup.window.hwnd = hwnd;
    auto target = client().window(lookup);
    if (target.error) return fail(target.error);
    if (target.window.tid != t_self->tid) return fail(5);
    PaintStruct ps{};
    ps.dc = acquire_dc(target.window.hwnd, false);
    if (!ps.dc) return fail(8);
    // Consume before entering WM_ERASEBKGND: nested invalidations are for
    // the next paint and EndPaint must not accidentally validate those.
    auto reply = begin_dc_paint(ps.dc);
    if (!ok(reply.status)) {
        release_dc(ps.dc);
        return fail(1400);
    }
    ps.rect = unpack(reply.msg);
    ++serial;
    clip_dc(ps.dc, ps.rect.left, ps.rect.top, ps.rect.right, ps.rect.bottom);
    auto finish = [ptr, ps, w = target.window, erase = reply.msg.message & 1](Call& next, u64) {
        if (!erase) return finish_begin(ptr, ps);
        return call_window_proc(next, w, 0x14, ps.dc, 0, [ptr, ps](Call&, u64 erased) mutable {
            ps.erase = !erased;
            return finish_begin(ptr, ps);
        });
    };
    if (reply.msg.message & 2) return call_window_proc(c, target.window, 0x85, 1, 0, std::move(finish));
    return finish(c, 0);
}

NTSYS(NtUserBeginPaint) {
    if (!AddressSpace::get().writable(c.arg(1), sizeof(PaintStruct))) return fail(998);
    return begin(c, c.arg(0), c.arg(1));
}

NTSYS(NtUserEndPaint) {
    PaintStruct ps;
    if (!AddressSpace::get().readable(c.arg(1), sizeof(ps))) return fail(998);
    std::memcpy(&ps, gp<void>(c.arg(1)), sizeof(ps));
    return messages::restore_icons(c, c.arg(0), release_dc(ps.dc, true));
}

NTSYS(NtUserGetDC) { return acquire_dc(c.arg(0), false); }
NTSYS(NtUserGetWindowDC) {
    auto dc = acquire_dc(c.arg(0), true);
    if (dc && tracking_theme_dc(c, c.arg(0))) clip_dc(dc, 0, 0, 0, 0);
    return dc;
}
NTSYS(NtUserGetDCEx) {
    if (c.arg32(2) & 0xc0) return acquire_region_dc(c.arg(0), c.arg32(1), c.arg32(2));
    return acquire_dc(c.arg(0), c.arg32(2) & 1);
}
NTSYS(NtUserReleaseDC) { return release_dc(c.arg(0)); }
}  // namespace

u64 paint_serial() { return serial; }
u64 default_paint(Call& c, u64 hwnd) { return begin(c, hwnd, 0); }
}  // namespace nt
