#include "abi/environment.hpp"
#include "dpi.hpp"
#include "position.hpp"
#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "window.hpp"
#include "window_call.hpp"
#include "frame_geometry.hpp"
#include "frame.hpp"

namespace nt {
namespace {

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

WindowRequest request(WindowOp op, u64 hwnd = 0) {
    WindowRequest req{};
    req.op = op;
    req.window.hwnd = hwnd;
    return req;
}

WindowReply lookup(u64 hwnd) { return client().window(request(WindowOp::Lookup, hwnd)); }

// DWMAPI maps DWMWA_USE_IMMERSIVE_DARK_MODE (19/20) to WCA_USEDARKMODECOLORS.
constexpr u32 wca_nc_rendering = 1, wca_dark_colors = 26;
struct CompositionAttribute { u32 id, pad; u64 data; u32 size, reserved; };

u64 composition_attribute(Call& c, bool set) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(1), sizeof(CompositionAttribute))) return fail(998);
    auto attr = *gp<CompositionAttribute>(c.arg(1));
    if (attr.id != wca_dark_colors && (set || attr.id != wca_nc_rendering)) return fail(87);
    if (attr.size < sizeof(u32)) return fail(122);
    if (set) {
        if (!vm.readable(attr.data, sizeof(u32))) return fail(998);
        auto req = request(WindowOp::SetDarkCaption, c.arg(0));
        req.value = *gp<u32>(attr.data) != 0;
        auto reply = client().window(req);
        return reply.error ? fail(reply.error) : 1;
    }
    if (!vm.writable(attr.data, sizeof(u32))) return fail(998);
    auto target = lookup(c.arg(0));
    if (target.error) return fail(target.error);
    *gp<u32>(attr.data) = attr.id == wca_dark_colors ? target.window.dark_caption : managed_caption(target.window);
    return 1;
}

NTSYS(NtUserGetWindowCompositionAttribute) { return composition_attribute(c, false); }
NTSYS(NtUserSetWindowCompositionAttribute) { return composition_attribute(c, true); }

NTSYS(NtUserGetWindowContextHelpId) {
    auto hwnd = c.arg(0);
    auto view = user_view();
    if (!view || !hwnd || view->windows[u16(hwnd)].handle != hwnd) return fail(1400);
    return view->windows[u16(hwnd)].context_help_id;
}

NTSYS(NtUserSetWindowContextHelpId) {
    auto req = request(WindowOp::SetHelpId, c.arg(0));
    req.value = c.arg32(1);
    auto reply = client().window(req);
    return reply.error ? fail(reply.error) : reply.value;
}

NTSYS(NtUserInternalGetWindowIcon) {
    auto target = lookup(c.arg(0));
    if (target.error) return fail(target.error);
    if (c.arg32(1) > 2) return fail(87);
    auto view = user_view();
    const auto& w = view->windows[u16(target.window.hwnd)];
    bool large = c.arg32(1) == 1;
    auto icon = large ? w.large_icon : w.small_icon;
    if (!icon) icon = large ? target.window.class_large_icon : target.window.class_small_icon;
    return icon ? icon : large ? view->default_large_icon : view->default_small_icon;
}

NTSYS(NtUserGetDoubleClickTime) { return user_view()->double_click_time; }

NTSYS(NtUserGetTopLevelWindow) {
    auto target = lookup(c.arg(0));
    while (!target.error && target.window.parent && target.window.parent != ~2ull)
        target = lookup(target.window.parent);
    return target.error ? fail(target.error) : target.window.hwnd;
}

NTSYS(NtUserIsTopLevelWindow) {
    auto target = lookup(c.arg(0));
    return !target.error && !target.window.parent;
}

// USER32 always passes descriptors for FindWindowExW, even for NULL filters.
// A class atom occupies Buffer, with both lengths zero.
bool capture(u64 ptr, std::u16string& text, u32* atom = nullptr, u32* present = nullptr) {
    auto& vm = AddressSpace::get();
    if (!ptr) return true;
    if (!vm.readable(ptr, sizeof(UnicodeString))) return false;
    auto us = *gp<UnicodeString>(ptr);
    if (atom && !us.Length && us.Buffer <= 0xffff) {
        *atom = us.Buffer;
        return true;
    }
    if ((us.Length & 1) || us.Length > us.MaximumLength) return false;
    if (present) *present = us.Buffer != 0;
    if (us.Length) {
        if (!vm.readable(us.Buffer, us.Length)) return false;
        text.assign(gp<char16_t>(us.Buffer), us.Length / 2);
    }
    return true;
}

// GetDesktopWindow follows CLIENTINFO.pDeskInfo and translates the root
// WND with the client delta. A thread need not have a desktop mapping yet.
u64 desktop_window() {
    auto& vm = AddressSpace::get();
    u64 info = *gp<u64>(t_self->teb + teb::DesktopInfo);
    if (!info || !vm.readable(info, 16)) return 0;
    u64 wnd = *gp<u64>(info + 8) + *gp<u64>(t_self->teb + teb::DesktopDelta);
    return wnd && vm.readable(wnd, 8) ? *gp<u64>(wnd) : 0;
}

NTSYS(NtUserBuildHwndList) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(7), sizeof(u32))) return st::ACCESS_VIOLATION;
    if (c.arg(0)) {
        HandleEntry e;
        if (!handles().entry(c.arg(0), e) || e.obj->type != ObjType::Desktop) return st::INVALID_HANDLE;
        if (!(e.access & 0x40)) return st::ACCESS_DENIED; // DESKTOP_ENUMERATE
    }
    // EnumChildWindows(NULL, ...) enumerates top-level windows.
    auto req = request(WindowOp::Enumerate);
    req.window.parent = c.arg(1);
    if (req.window.parent && req.window.parent == desktop_window()) req.window.parent = 0;
    req.window.tid = c.arg32(4);
    if (c.arg32(2) && req.window.parent) req.flags |= 1;
    if (!c.arg32(3)) req.flags |= 2; // include message-only windows
    auto reply = client().window(req);
    if (reply.error) return reply.error == 1444 ? st::INVALID_CID : st::INVALID_HANDLE;
    // USER32 retries with this many slots, then calls the callback count-1 times.
    u32 count = reply.handles.size() + 1;
    *gp<u32>(c.arg(7)) = count;
    if (c.arg32(5) < count) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(c.arg(6), sizeof(u64) * count)) return st::ACCESS_VIOLATION;
    auto out = gp<u64>(c.arg(6));
    *std::copy(reply.handles.begin(), reply.handles.end(), out) = 1; // HWND_BOTTOM
    return st::SUCCESS;
}

NTSYS(NtUserFindWindowEx) {
    auto req = request(WindowOp::Find);
    req.window.parent = c.arg(0);
    if (req.window.parent && req.window.parent == desktop_window()) req.window.parent = 0;
    req.value = c.arg(1);
    if (!capture(c.arg(2), req.window.class_name, &req.window.atom) ||
        !capture(c.arg(3), req.window.title, nullptr, &req.flags)) return fail(998);
    auto reply = client().window(req);
    return reply.error ? fail(reply.error) : reply.value;
}

u64 property(Call& c, WindowOp op, bool named = false) {
    if (!c.arg(0)) return fail(1400);
    auto req = request(op, c.arg(0));
    if (named) {
        if (!capture(c.arg(1), req.name)) return fail(998);
        if (req.name.empty() || req.name.size() > 255) return fail(87);
    } else {
        req.window.atom = c.arg32(1) & 0xffff; // RemoveProp marks resolved names with bit 16
        if (!req.window.atom) return fail(87);
    }
    if (op == WindowOp::SetProp) req.value = c.arg(2);
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    return op == WindowOp::SetProp ? 1 : reply.value;
}

NTSYS(NtUserGetProp) {
    // COMCTL32 repeatedly resolves the same atom while dispatching a single
    // mouse move. Cache just the last successful lookup, not a property map.
    struct LastProperty { u64 serial, hwnd, value; u16 atom; };
    static thread_local LastProperty last;
    auto view = user_view();
    u64 hwnd = c.arg(0);
    u16 atom = c.arg32(1);
    u64 serial = view ? __atomic_load_n(&view->property_serial, __ATOMIC_ACQUIRE) : 0;
    if (serial && last.serial == serial && last.hwnd == hwnd && last.atom == atom) return last.value;
    auto value = property(c, WindowOp::GetProp);
    // A concurrent mutation during the RPC invalidates the *old* serial.
    if (value) last = {serial, hwnd, value, atom};
    return value;
}
NTSYS(NtUserGetProp2) { return property(c, WindowOp::GetProp, true); }
NTSYS(NtUserSetProp) { return property(c, WindowOp::SetProp); }
NTSYS(NtUserSetProp2) { return property(c, WindowOp::SetProp, true); }
NTSYS(NtUserRemoveProp) { return property(c, WindowOp::RemoveProp); }

// GetWindowLongPtrA(GWLP_WNDPROC) on a Unicode window. USER32 treats
// every nonzero result as a callable procedure or an encoded USER handle.
NTSYS(NtUserGetCPD) {
    auto req = request(WindowOp::GetCallProc, c.arg(0));
    req.flags = c.arg32(1);
    req.value = c.arg(2);
    auto reply = client().window(req);
    return reply.error ? fail(reply.error) : reply.value;
}

// On this USER32, GetWindowLong[Ptr], GetWindow, GetParent and both rectangle
// getters read the shared WND directly. Store publishes mutations there.
u64 window_long(Call& c, WindowOp op, u32 width) {
    auto req = request(op, c.arg(0));
    req.index = static_cast<i32>(c.arg32(1));
    req.flags = width;
    if (op == WindowOp::SetLong) req.value = width == 4 ? c.arg32(2) : c.arg(2);
    if (op == WindowOp::SetLong && (req.index == -16 || req.index == -20)) {
        auto target = lookup(req.window.hwnd);
        if (target.error) return fail(target.error);
        auto& w = target.window;
        u32 old = req.index == -16 ? w.style : w.exstyle;
        if (w.tid == t_self->tid && w.proc && old != u32(req.value)) {
            // WM_STYLECHANGING may rewrite styleNew. Keep the STYLESTRUCT
            // on the guest stack until WM_STYLECHANGED has returned.
            struct Style { u32 before, after; };
            auto rsp = c.rsp(), buf = align_down(rsp - sizeof(Style), 16);
            if (!AddressSpace::get().writable(buf, sizeof(Style))) return fail(1001);
            *gp<Style>(buf) = {old, u32(req.value)};
            c.reg(REG_RSP) = buf;
            return call_window_proc(c, w, 0x7c, req.index, buf,
                [req, rsp, buf, old](Call& next, u64) mutable -> u64 {
                    next.reg(REG_RSP) = rsp;
                    if (!AddressSpace::get().writable(buf, sizeof(Style))) return fail(998);
                    req.value = gp<Style>(buf)->after;
                    auto reply = client().window(req);
                    if (reply.error) return fail(reply.error);
                    gp<Style>(buf)->before = old;
                    next.reg(REG_RSP) = buf;
                    return call_window_proc(next, reply.window, 0x7d, req.index, buf,
                        [rsp, old](Call& end, u64) {
                            end.reg(REG_RSP) = rsp;
                            return old;
                        });
                });
        }
    }
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    if (op == WindowOp::SetLong && req.index >= 0)
        publish_control_bytes(req.window.hwnd, req.index, width, req.value);
    return width == 4 ? static_cast<u32>(reply.value) : reply.value;
}

// USER32 encodes a state flag as a byte offset from tagWND.state and a mask.
// Controls set their implicit styles during creation (e.g. CBS_HASSTRINGS).
u64 change_style_flag(Call& c, bool set) {
    u32 flag = c.arg32(1), byte = flag >> 8;
    if (byte < 12 || byte > 15) return fail(87);
    auto target = lookup(c.arg(0));
    if (target.error) return fail(target.error);
    if (target.window.tid != t_self->tid) return fail(5);
    u32 mask = (flag & 255) << ((byte - 12) * 8);
    auto req = request(WindowOp::SetLong, target.window.hwnd);
    req.index = -16; // GWL_STYLE
    req.flags = 4;
    req.value = set ? target.window.style | mask : target.window.style & ~mask;
    if (req.value == target.window.style) return 1;
    auto reply = client().window(req);
    return reply.error ? fail(reply.error) : 1;
}

NTSYS(NtUserSetWindowState) { return change_style_flag(c, true); }
NTSYS(NtUserClearWindowState) { return change_style_flag(c, false); }

NTSYS(NtUserGetWindowLong) { return window_long(c, WindowOp::GetLong, 4); }
NTSYS(NtUserGetWindowLongPtr) { return window_long(c, WindowOp::GetLong, 8); }
NTSYS(NtUserSetWindowLong) { return window_long(c, WindowOp::SetLong, 4); }
NTSYS(NtUserSetWindowLongPtr) { return window_long(c, WindowOp::SetLong, 8); }

NTSYS(NtUserSetParent) {
    auto req = request(WindowOp::SetParent, c.arg(0));
    req.window.parent = c.arg(1);
    if (req.window.parent && req.window.parent == desktop_window()) req.window.parent = 0;
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    return reply.value ? reply.value : desktop_window();
}

u64 parent_of(const WindowInfo& w) {
    switch (w.style & 0xc0000000u) {
        case 0: return 0;
        case 0x40000000: return w.parent;
        default: return w.owner;
    }
}

NTSYS(NtUserGetParent) {
    auto reply = lookup(c.arg(0));
    return reply.error ? fail(reply.error) : parent_of(reply.window);
}

NTSYS(NtUserGetAncestor) {
    auto reply = lookup(c.arg(0));
    if (reply.error) return fail(reply.error);
    const u32 mode = c.arg32(1);
    if (mode == 1) return reply.window.parent ? reply.window.parent : desktop_window();
    if (mode != 2 && mode != 3) return fail(87);
    // Each lookup is a separate snapshot: also bound a walk racing reparenting.
    for (unsigned depth = 0; depth < 65536; ++depth) {
        const auto& w = reply.window;
        u64 next = mode == 2 ? w.parent : parent_of(w);
        if (!next || next == ~2ull || next == w.hwnd) return w.hwnd;
        auto ancestor = lookup(next);
        if (ancestor.error) return w.hwnd;
        reply = std::move(ancestor);
    }
    return fail(87);
}

NTSYS(NtUserGetWindow) {
    auto reply = lookup(c.arg(0));
    if (reply.error) return fail(reply.error);
    auto& w = reply.window;
    u32 cmd = c.arg32(1);
    if (cmd == 4) return w.owner;
    if (cmd > 6) return fail(87);
    auto req = request(WindowOp::Children, cmd == 5 ? w.hwnd : w.parent);
    auto list = client().window(req);
    if (list.error) return fail(list.error);
    const auto& siblings = list.handles;
    if (cmd == 6) {
        for (auto handle : siblings) {
            auto popup = lookup(handle);
            if (!popup.error && popup.window.owner == w.hwnd && !(popup.window.style & 0x08000000)) return handle;
        }
        return w.hwnd;
    }
    if (siblings.empty()) return 0;
    if (cmd == 0 || cmd == 5) return siblings.front();
    if (cmd == 1) return siblings.back();
    auto it = std::find(siblings.begin(), siblings.end(), w.hwnd);
    if (it == siblings.end()) return 0;
    if (cmd == 2) return ++it == siblings.end() ? 0 : *it;
    return it == siblings.begin() ? 0 : *--it;
}

NTSYS(NtUserQueryWindow) {
    auto reply = lookup(c.arg(0));
    if (reply.error) return fail(reply.error);
    switch (c.arg32(1)) {
        case 0: return reply.window.pid;
        case 1: return reply.window.tid;
        default: return fail(87);
    }
}

u64 copy_text(u64 dest, u32 capacity, const std::u16string& text) {
    if (!capacity) return 0;
    auto length = std::min<size_t>(text.size(), capacity - 1);
    if (!AddressSpace::get().writable(dest, (length + 1) * 2)) return fail(998);
    auto out = gp<char16_t>(dest);
    std::memcpy(out, text.data(), length * 2);
    out[length] = 0;
    return length;
}

NTSYS(NtUserGetClassName) {
    auto reply = lookup(c.arg(0));
    if (reply.error) return fail(reply.error);
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(2), sizeof(UnicodeString)) || !vm.writable(c.arg(2), sizeof(u16))) return fail(998);
    auto us = gp<UnicodeString>(c.arg(2));
    auto length = copy_text(us->Buffer, us->MaximumLength / 2, reply.window.class_name);
    us->Length = length * 2;
    return length;
}

NTSYS(NtUserInternalGetWindowText) {
    auto reply = lookup(c.arg(0));
    if (reply.error) return fail(reply.error);
    if (static_cast<i32>(c.arg32(2)) <= 0) return 0;
    return copy_text(c.arg(1), c.arg32(2), reply.window.title);
}

NTSYS(NtUserDefSetText) {
    auto req = request(WindowOp::SetText, c.arg(0));
    if (c.arg(1)) {
        struct LargeString { u32 length, maximum; u64 buffer; };
        auto& vm = AddressSpace::get();
        if (!vm.readable(c.arg(1), sizeof(LargeString))) return fail(998);
        auto str = *gp<LargeString>(c.arg(1));
        bool ansi = str.maximum >> 31;
        if (str.length > (str.maximum & 0x7fffffff) || (!ansi && (str.length & 1))) return fail(87);
        if (str.length && !vm.readable(str.buffer, str.length)) return fail(998);
        if (str.length && ansi) {
            auto bytes = gp<unsigned char>(str.buffer);
            req.window.title.assign(bytes, bytes + str.length);
        } else if (str.length) req.window.title.assign(gp<char16_t>(str.buffer), str.length / 2);
    }
    auto reply = client().window(req);
    return reply.error ? fail(reply.error) : 1;
}

struct Rect { i32 left, top, right, bottom; };

Rect bounds(const WindowInfo& w) {
    return {w.x, w.y, static_cast<i32>(u32(w.x) + w.width), static_cast<i32>(u32(w.y) + w.height)};
}

u64 query_rect(Call& c, bool client_area) {
    auto req = request(WindowOp::Lookup, c.arg(0));
    req.flags = 2; // screen coordinates
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    if (!AddressSpace::get().writable(c.arg(1), sizeof(Rect))) return fail(998);
    auto& w = reply.window;
    auto frame = frame_insets(w);
    auto rect = client_area ? Rect{0, 0, std::max(0, w.width - frame.left - frame.right),
                                  std::max(0, w.height - frame.top - frame.bottom)} : bounds(w);
    *gp<Rect>(c.arg(1)) = monitor_bounds(rect, w.dpi, current_dpi());
    return 1;
}

NTSYS(NtUserGetWindowRect) { return query_rect(c, false); }
NTSYS(NtUserGetClientRect) { return query_rect(c, true); }

NTSYS(NtUserGetWindowPlacement) {
    auto req = request(WindowOp::GetPlacement, c.arg(0));
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(1), sizeof(u32)) || !vm.writable(c.arg(1), sizeof(WindowPlacement))) return fail(998);
    auto out = gp<WindowPlacement>(c.arg(1));
    if (out->length != sizeof(WindowPlacement)) return fail(87);
    auto& p = reply.placement;
    p.flags = 0; // Restore-to-maximized is private to the next SW_RESTORE.
    convert_placement(p, reply.window.dpi, placement_dpi(reply.window));
    *out = p;
    return 1;
}

} // namespace
} // namespace nt
