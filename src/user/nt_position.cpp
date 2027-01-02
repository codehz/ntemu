#include "abi/environment.hpp"
#include <algorithm>
#include <map>
#include <optional>
#include "boot.hpp"
#include "frame_geometry.hpp"
#include "kernel_client.hpp"
#include "position.hpp"
#include "vm.hpp"
#include "window_call.hpp"

namespace nt {
namespace {
void logical_area(WindowReply& monitor, u32 dpi) {
    auto& w = monitor.window;
    auto edge = [&](i64 x) { return monitor_edge(x, monitor.value, dpi); };
    auto right = edge(i64(w.x) + w.width), bottom = edge(i64(w.y) + w.height);
    w.x = edge(w.x);
    w.y = edge(w.y);
    w.width = right - w.x;
    w.height = bottom - w.y;
}
} // namespace

// A saved outer rectangle can be smaller than its own nonclient frame.
// Recover before WM_CREATE so controls lay out against a usable client area.
u32 resolve_initial_bounds(WindowInfo& w) {
    bool overlapped = !(w.style & 0xc0000000u);
    bool default_size = w.width == INT32_MIN;
    if (overlapped && (w.style & 0xc40000) == 0xc40000) { // caption and sizing frame
        auto frame = frame_insets(w);
        default_size |= w.width <= frame.left + frame.right || w.height <= frame.top + frame.bottom;
    }
    if (w.x != INT32_MIN && !default_size) return 0;
    WindowInfo area;
    if (overlapped) {
        WindowRequest req{WindowOp::Monitor};
        req.window.hwnd = w.hwnd;
        auto monitor = client().window(req);
        if (monitor.error) return monitor.error;
        logical_area(monitor, w.dpi);
        area = std::move(monitor.window);
    }
    // CW_USEDEFAULT applies to coordinate pairs.
    if (w.x == INT32_MIN) {
        w.x = area.x + area.width / 8;
        w.y = area.y + area.height / 8;
    }
    if (default_size) {
        w.width = area.width - area.width / 4;
        w.height = area.height - area.height / 4;
    }
    return 0;
}

namespace {
constexpr u32 visible = 0x10000000, minimized = 0x20000000, maximized = 0x01000000;
constexpr u32 no_size = 1, no_move = 2, no_order = 4, no_redraw = 8, no_activate = 16,
              frame_changed = 32, show = 64, hide = 128, no_changing = 0x400;

struct WindowPos {
    u64 hwnd, after;
    i32 x, y, width, height;
    u32 flags, padding = 0;
};
static_assert(sizeof(WindowPos) == 40);
// WM_GETMINMAXINFO: ptReserved, ptMaxSize, ptMaxPosition, ptMinTrackSize,
// ptMaxTrackSize. Track limits apply to the outer window in its own DPI.
struct MinMaxInfo {
    struct Point { i32 x, y; } reserved, size, position, minimum, maximum;
};
static_assert(sizeof(MinMaxInfo) == 40);

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

WindowReply lookup(u64 hwnd, WindowOp op = WindowOp::Lookup) {
    WindowRequest req{op};
    req.window.hwnd = hwnd;
    return client().window(req);
}

u32 pack(u32 low, u32 high) { return (low & 0xffff) | (high << 16); }

// The WINDOWPOS is guest memory across callbacks. Never trust its hwnd or
// retain a procedure pointer across reentrant destruction/subclassing.
struct Change {
    u64 hwnd, rsp, address;
    int command;
    bool result;
    bool resized = false, moved = false;
    WindowCompletion done;
    std::optional<WindowPlacement> placement;
    bool from_host = false;

    u64 finish(Call& c, u32 error = 0) const {
        c.reg(REG_RSP) = rsp;
        if (done && !error) return done(c, result);
        return error ? fail(error) : result;
    }

    u64 notify(Call& c, u64) const {
        if (!resized && !moved) return finish(c);
        auto current = lookup(hwnd);
        // A destroyed window ends host notification, not the interrupted message pump.
        if (current.error) return finish(c, from_host ? 0 : current.error);
        auto& w = current.window;
        auto frame = frame_insets(w);
        if (resized) {
            u32 type = w.style & minimized ? 1 : w.style & maximized ? 2 : 0;
            u32 size = type == 1 ? 0 : pack(std::max(0, w.width - frame.left - frame.right),
                                             std::max(0, w.height - frame.top - frame.bottom));
            auto next = *this;
            next.resized = false;
            return call_window_proc(c, w, 5, type, size, [next](Call& c, u64 r) { return next.notify(c, r); });
        }
        u32 origin = pack(u32(w.x) + frame.left, u32(w.y) + frame.top);
        return call_window_proc(c, w, 3, 0, origin, [*this](Call& c, u64) { return finish(c); });
    }

    u64 commit(Call& c) {
        auto current = lookup(hwnd);
        if (current.error) return finish(c, current.error);
        if (!AddressSpace::get().writable(address, sizeof(WindowPos))) return finish(c, 998);
        auto pos = *gp<WindowPos>(address);
        pos.hwnd = hwnd;
        auto& old = current.window;
        if (pos.flags & no_move) pos.x = old.x, pos.y = old.y;
        if (pos.flags & no_size) pos.width = old.width, pos.height = old.height;
        pos.width = std::max(0, pos.width);
        pos.height = std::max(0, pos.height);
        WindowRequest req{placement ? WindowOp::SetPlacement : WindowOp::Position};
        if (placement) req.placement = *placement;
        auto& w = req.window;
        w.hwnd = hwnd;
        w.x = pos.x;
        w.y = pos.y;
        w.width = pos.width;
        w.height = pos.height;
        w.style = old.style;
        w.exstyle = old.exstyle;
        if (pos.flags & show) w.style |= visible;
        if (pos.flags & hide) w.style &= ~visible;
        if (!(pos.flags & no_order)) {
            if (pos.after == ~0ull) w.exstyle |= 8;
            if (pos.after == ~1ull || pos.after == 1) w.exstyle &= ~8u;
        }
        switch (command) {
        case 2: case 6: case 7: case 11: w.style = (w.style & ~maximized) | minimized; break;
        case 3: w.style = (w.style & ~minimized) | maximized; break;
        case 1: case 4: case 9: case 10: w.style &= ~(minimized | maximized); break;
        }
        moved = w.x != old.x || w.y != old.y;
        resized = w.width != old.width || w.height != old.height || ((w.style ^ old.style) & (minimized | maximized));
        if (!moved) pos.flags |= no_move;
        if (!resized) pos.flags |= no_size;
        // Overlapped windows lay out their children on first show even
        // when the initial WINDOWPOS did not change their exterior size.
        if (!(old.style & (visible | 0xc0000000)) && (w.style & visible)) resized = true;
        bool unchanged = !moved && !resized && w.style == old.style && (pos.flags & no_order) &&
                         !(pos.flags & frame_changed);
        if (unchanged && !placement) return finish(c);
        req.flags = pos.flags;
        req.value = pos.after;
        auto reply = client().window(req);
        if (reply.error) return finish(c, reply.error);
        if (unchanged) return finish(c);
        *gp<WindowPos>(address) = pos;
        return call_window_proc(c, reply.window, 0x47, 0, address,
                                [*this](Call& c, u64 r) { return notify(c, r); });
    }

    u64 constrain(Call& c) {
        auto current = lookup(hwnd);
        if (current.error) return finish(c, current.error);
        const auto& w = current.window;
        if (!AddressSpace::get().readable(address, sizeof(WindowPos))) return finish(c, 998);
        auto flags = gp<WindowPos>(address)->flags;
        if ((flags & no_size) || !(w.style & 0x40000) || (w.style & (0x40000000 | minimized)) || command == 3)
            return commit(c);

        WindowRequest req{WindowOp::Monitor};
        req.window.hwnd = hwnd;
        auto monitor = client().window(req);
        if (monitor.error) return finish(c, monitor.error);
        logical_area(monitor, w.dpi);
        auto& area = monitor.window;
        auto ptr = align_down(address - sizeof(MinMaxInfo), 16);
        if (!AddressSpace::get().writable(ptr, sizeof(MinMaxInfo))) return finish(c, 1001);
        *gp<MinMaxInfo>(ptr) = {{}, {area.width, area.height}, {area.x, area.y}, {}, {INT32_MAX, INT32_MAX}};
        c.reg(REG_RSP) = ptr;
        return call_window_proc(c, w, 0x24, 0, ptr, [*this, ptr](Call& next, u64) mutable {
            auto& vm = AddressSpace::get();
            if (!vm.readable(ptr, sizeof(MinMaxInfo)) || !vm.writable(address, sizeof(WindowPos)))
                return finish(next, 998);
            auto limits = *gp<MinMaxInfo>(ptr);
            auto& pos = *gp<WindowPos>(address);
            auto clamp = [](i32 value, i32 low, i32 high) {
                return std::max(low, high > 0 ? std::min(value, high) : value);
            };
            pos.width = clamp(pos.width, limits.minimum.x, limits.maximum.x);
            pos.height = clamp(pos.height, limits.minimum.y, limits.maximum.y);
            next.reg(REG_RSP) = address;
            return commit(next);
        });
    }

    u64 changing(Call& c, const WindowInfo& w, u32 flags) {
        if (flags & no_changing) return commit(c);
        return call_window_proc(c, w, 0x46, 0, address, [*this](Call& c, u64) mutable { return constrain(c); });
    }
};

u64 position(Call& c, const WindowInfo& w, WindowPos pos, int command = -1, WindowCompletion done = {},
             std::optional<WindowPlacement> placement = {}) {
    auto address = align_down(c.rsp() - sizeof(pos), 16);
    if (!AddressSpace::get().writable(address, sizeof(pos))) return fail(1001);
    *gp<WindowPos>(address) = pos;
    // Only ShowWindow returns the previous visibility rather than success.
    Change change{w.hwnd, c.rsp(), address, command, placement || command < 0 || bool(w.style & visible),
                  false, false, std::move(done), placement};
    c.reg(REG_RSP) = address;
    if (command >= 0 && bool(w.style & visible) != bool(command)) {
        return call_window_proc(c, w, 0x18, command != 0, 0, [change, flags = pos.flags](Call& c, u64) mutable {
            auto current = lookup(change.hwnd);
            if (current.error) return change.finish(c, current.error);
            return change.changing(c, current.window, flags);
        });
    }
    return change.changing(c, w, pos.flags);
}

struct Deferred {
    std::vector<WindowPos> positions;
    size_t next = 0;
};
thread_local std::map<u32, Deferred> batches;
thread_local u32 batch_id = 0x30000000;

NTSYS(NtUserBeginDeferWindowPos) {
    auto count = c.arg32(0);
    if (count > 65535) return fail(87);
    batches[++batch_id].positions.reserve(count);
    return batch_id;
}

NTSYS(NtUserDeferWindowPosAndBand) {
    auto it = batches.find(c.arg32(0));
    if (it == batches.end()) return fail(1405);
    auto& list = it->second.positions;
    WindowPos p{c.arg(1), c.arg(2), i32(c.arg32(3)), i32(c.arg32(4)), i32(c.arg32(5)),
                i32(c.arg32(6)), c.arg32(7)};
    auto target = lookup(p.hwnd);
    if (target.error || target.window.tid != t_self->tid) {
        batches.erase(it);
        return fail(target.error ? target.error : 5);
    }
    for (auto& old : list) {
        if (old.hwnd != p.hwnd) continue;
        if (!(p.flags & no_move)) old.x = p.x, old.y = p.y;
        if (!(p.flags & no_size)) old.width = p.width, old.height = p.height;
        if (!(p.flags & no_order)) old.after = p.after;
        constexpr u32 keep = no_move | no_size | no_order | no_activate | no_redraw | no_changing;
        old.flags = ((old.flags & p.flags) & keep) | ((old.flags | p.flags) & ~keep);
        return it->first;
    }
    list.push_back(p);
    return it->first;
}

u64 apply_batch(Call& c, std::shared_ptr<Deferred> batch) {
    if (batch->next == batch->positions.size()) return 1;
    auto p = batch->positions[batch->next++];
    auto current = lookup(p.hwnd);
    if (current.error) return fail(current.error);
    return position(c, current.window, p, -1, [batch](Call& next, u64) { return apply_batch(next, batch); });
}

NTSYS(NtUserEndDeferWindowPosEx) {
    auto batch = batches.extract(c.arg32(0));
    if (!batch) return fail(1405);
    return apply_batch(c, std::make_shared<Deferred>(std::move(batch.mapped())));
}

NTSYS(NtUserSetWindowPos) {
    auto current = lookup(c.arg(0));
    if (current.error) return fail(current.error);
    return position(c, current.window, {c.arg(0), c.arg(1), i32(c.arg32(2)), i32(c.arg32(3)),
                                        i32(c.arg32(4)), i32(c.arg32(5)), c.arg32(6)});
}

NTSYS(NtUserMoveWindow) {
    auto current = lookup(c.arg(0));
    if (current.error) return fail(current.error);
    return position(c, current.window, {c.arg(0), 0, i32(c.arg32(1)), i32(c.arg32(2)), i32(c.arg32(3)),
                                        i32(c.arg32(4)), no_order | no_activate | (c.arg32(5) ? 0 : no_redraw)});
}

u64 maximize(Call& c, const WindowInfo& w, const WindowPlacement& p, bool set_placement) {
    WindowRequest req{WindowOp::Monitor};
    req.window.hwnd = w.hwnd;
    auto monitor = client().window(req);
    if (monitor.error) return fail(monitor.error);
    logical_area(monitor, w.dpi);
    auto& m = monitor.window;
    if (p.max_x != -1 || p.max_y != -1) {
        m.x = p.max_x;
        m.y = p.max_y;
    }
    WindowPos pos{w.hwnd, 0, m.x, m.y, m.width, m.height, no_order | show};
    return position(c, w, pos, 3, {}, set_placement ? std::optional{p} : std::nullopt);
}

NTSYS(NtUserSetWindowPlacement) {
    if (!AddressSpace::get().readable(c.arg(1), sizeof(WindowPlacement))) return fail(998);
    auto placement = *gp<WindowPlacement>(c.arg(1));
    if (placement.length != sizeof(WindowPlacement) || placement.show > 11) return fail(87);
    auto current = lookup(c.arg(0), WindowOp::GetPlacement);
    if (current.error) return fail(current.error);
    convert_placement(placement, placement_dpi(current.window), current.window.dpi);
    auto& r = placement.normal;
    i64 width = i64(r.right) - r.left, height = i64(r.bottom) - r.top;
    if (width < 0 || height < 0 || width > INT32_MAX || height > INT32_MAX) return fail(87);
    auto hwnd = current.window.hwnd;
    WindowInfo normal{};
    normal.hwnd = hwnd;
    normal.dpi = current.window.dpi;
    normal.style = current.window.style & ~(minimized | maximized);
    normal.exstyle = current.window.exstyle;
    normal.menu = current.window.menu;
    normal.menu_rows = current.window.menu_rows;
    normal.x = r.left;
    normal.y = r.top;
    normal.width = i32(width);
    normal.height = i32(height);
    if (auto error = resolve_initial_bounds(normal)) return fail(error);
    r = {normal.x, normal.y, i32(i64(normal.x) + normal.width), i32(i64(normal.y) + normal.height)};
    WindowPos pos{hwnd, 0, normal.x, normal.y, normal.width, normal.height, no_order};
    int command = placement.show;
    if (command == 3 || (command == 9 && (current.placement.flags & wpf_restore_maximized)))
        return maximize(c, current.window, placement, true);
    // No transient normal-size window when changing the restore bounds of
    // an iconic or maximized window. Commit both records in one request.
    if (command == 2 || command == 6 || command == 7 || command == 11 ||
        ((command == 0 || command == 5 || command == 8) && current.placement.show != 1))
        pos.flags |= no_size | no_move;
    pos.flags |= command ? show : hide;
    if (!command || command == 4 || command == 7 || command == 8) pos.flags |= no_activate;
    return position(c, current.window, pos, command, {}, placement);
}

NTSYS(NtUserShowWindow) { return show_window(c, c.arg(0), i32(c.arg32(1))); }
} // namespace

// Unlike SetWindowPos, a host configure has no proposal to constrain or
// commit. Use the same notification sequence without echoing it to the host.
u64 notify_host_position(Call& c, const WindowInfo& w, bool moved, bool resized, WindowCompletion done) {
    auto address = align_down(c.rsp() - sizeof(WindowPos), 16);
    if (!AddressSpace::get().writable(address, sizeof(WindowPos))) return done(c, 0);
    u32 flags = no_order | no_activate | (moved ? 0 : no_move) | (resized ? 0 : no_size);
    *gp<WindowPos>(address) = {w.hwnd, 0, w.x, w.y, w.width, w.height, flags};
    Change change{w.hwnd, c.rsp(), address, -1, false, resized, moved, std::move(done), {}, true};
    c.reg(REG_RSP) = address;
    return call_window_proc(c, w, 0x47, 0, address,
                            [change](Call& next, u64 r) { return change.notify(next, r); });
}

u64 show_window(Call& c, u64 hwnd, int command) {
    if (command < 0 || command > 11) return fail(87);
    auto current = lookup(hwnd, WindowOp::GetPlacement);
    if (current.error) return fail(current.error);
    auto& w = current.window;
    WindowPos pos{hwnd, 0, w.x, w.y, w.width, w.height, no_order | no_size | no_move | (command ? show : hide)};
    if (!command || command == 4 || command == 7 || command == 8) pos.flags |= no_activate;
    auto& p = current.placement;
    if (command == 3 || (command == 9 && (p.flags & wpf_restore_maximized)))
        return maximize(c, w, p, false);
    if ((command == 1 || command == 4 || command == 9 || command == 10) && p.show != 1) {
        pos.x = p.normal.left;
        pos.y = p.normal.top;
        pos.width = i32(u32(p.normal.right) - u32(pos.x));
        pos.height = i32(u32(p.normal.bottom) - u32(pos.y));
        pos.flags &= ~(no_size | no_move);
    } else if ((!command && !(w.style & visible)) || ((command == 5 || command == 8) && (w.style & visible))) {
        return bool(w.style & visible);
    }
    return position(c, w, pos, command);
}
} // namespace nt
