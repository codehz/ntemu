#include <map>
#include <set>
#include "window_call.hpp"
#include "window_class.hpp"
#include "callback.hpp"
#include "kernel_client.hpp"
#include "vm.hpp"

namespace nt {
namespace {
constexpr u32 wm_create = 1, wm_nccreate = 0x81;

// Keep registration alive through the last callback, including destruction
// initiated from inside WM_CREATE. Only the owner thread runs the procedure.
thread_local std::map<u64, std::shared_ptr<WindowClass>> live_classes;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

struct CreateStruct {
    u64 params, instance, menu, parent;
    i32 height, width, y, x;
    u32 style, padding;
    u64 name, class_name;
    u32 exstyle, reserved;
};
static_assert(sizeof(CreateStruct) == 0x50 && offsetof(CreateStruct, name) == 0x38);

// Win32k LARGE_STRING lengths are byte counts, not UNICODE_STRING's USHORTs.
bool read_string(u64 address, std::u16string& text, u64& ptr, u32 limit) {
    struct LargeString { u32 length, capacity; u64 data; };
    auto& vm = AddressSpace::get();
    if (!address) return true;
    if (!vm.readable(address, sizeof(LargeString))) return false;
    auto s = *gp<LargeString>(address);
    if (s.length & 1 || s.length > limit * 2 || s.length > s.capacity || (s.capacity >> 31)) return false;
    ptr = s.data;
    if (!s.length) return true;
    if (!vm.readable(s.data, s.length)) return false;
    text.assign(gp<const char16_t>(s.data), s.length / 2);
    return true;
}

u64 forget(u64 hwnd) {
    WindowRequest r{WindowOp::Destroy};
    r.window.hwnd = hwnd;
    auto result = client().window(r);
    live_classes.erase(hwnd);
    return result.error ? fail(result.error) : 1;
}

NTSYS(NtUserCreateWindowEx) {
    WindowRequest request{WindowOp::Create};
    auto& w = request.window;
    u64 class_ptr = c.arg(1), title_ptr = 0;
    u32 atom = 0;
    if (class_ptr <= 0xffff) atom = class_ptr;
    else if (!read_string(c.arg(1), w.class_name, class_ptr, 255)) return fail(87);
    if (!read_string(c.arg(3), w.title, title_ptr, 28000)) return fail(87);
    w.instance = c.arg(11);
    auto cls = find_window_class(w.class_name, atom, w.instance);
    if (!cls) return fail(1407);
    w.class_name = cls->name;
    w.atom = cls->atom;
    w.proc = cls->proc;
    w.exstyle = c.arg32(0);
    w.style = c.arg32(4);
    w.x = c.arg32(5);
    w.y = c.arg32(6);
    w.width = c.arg32(7);
    w.height = c.arg32(8);
    w.parent = c.arg(9);
    w.menu = c.arg(10);
    request.flags = cls->extra_bytes;
    const auto rsp = c.rsp();
    u64 cs = align_down(rsp - sizeof(CreateStruct), 16);
    if (!AddressSpace::get().writable(cs, sizeof(CreateStruct))) return fail(1001);
    *gp<CreateStruct>(cs) = {c.arg(12), w.instance, w.menu, w.parent, w.height, w.width, w.y, w.x,
                             w.style, 0, title_ptr, class_ptr, w.exstyle, 0};
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    const u64 hwnd = result.window.hwnd;
    live_classes.emplace(hwnd, std::move(cls));
    c.reg(REG_RSP) = cs;
    return call_window_proc(c, result.window, wm_nccreate, 0, cs, [hwnd, cs, rsp](Call& c, u64 accepted) -> u64 {
        if (accepted && live_classes.contains(hwnd)) {
            WindowRequest lookup{WindowOp::Lookup};
            lookup.window.hwnd = hwnd;
            auto current = client().window(lookup);
            if (!current.error) {
                return call_window_proc(c, current.window, wm_create, 0, cs, [hwnd, rsp](Call& c, u64 value) -> u64 {
                    c.reg(REG_RSP) = rsp;
                    if (!live_classes.contains(hwnd)) return 0;
                    if (value != UINT64_MAX) return hwnd;
                    forget(hwnd);
                    return 0;
                });
            }
        }
        c.reg(REG_RSP) = rsp;
        if (live_classes.contains(hwnd)) forget(hwnd);
        return 0;
    });
}
}  // namespace

u64 destroy_window(Call&, u64 hwnd) {
    if (!live_classes.contains(hwnd)) return fail(1400);
    return forget(hwnd);
}

NTSYS(NtUserDestroyWindow) { return destroy_window(c, c.arg(0)); }

u64 call_window_proc(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp, WindowCompletion done) {
    // USER32!__fnDWORD receives a scalar packet. All pointer arguments have
    // already been placed in the receiving process's guest address space.
    struct Packet { u64 hwnd; u32 message, padding; u64 wp, lp, extra, proc; };
    Packet packet{w.hwnd, message, 0, wp, lp, 0, w.proc};
    if (!w.proc || w.tid != t_self->tid || w.pid != process().pid) return done(c, 0);
    auto finish = [done = std::move(done)](Call& c, NTSTATUS status, u64 buffer, u32 size) {
        u64 value = 0;
        if (ok(status) && size == 0x18 && AddressSpace::get().readable(buffer, size))
            std::memcpy(&value, gp<void>(buffer), sizeof(value));
        return done(c, value);
    };
    auto status = dispatch_user_callback(c, 2, &packet, sizeof(packet), finish);
    return ok(status) ? 0 : finish(c, status, 0, 0);
}
}  // namespace nt
