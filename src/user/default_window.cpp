#include "message_internal.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "user_thread.hpp"
#include "user_cursor.hpp"
#include "vm.hpp"
#include "gdi/gdi.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "menu.hpp"
#include "theme_paint.hpp"

namespace nt {
u32 accelerator_modifiers();

namespace messages {
namespace {

u64 control_color(Call& c, u64 owner, u64 hwnd, u64 dc, u32 message,
                  WindowCompletion done = [](Call&, u64 brush) { return brush; }) {
    if (message < 0x132 || message > 0x138) return 0;
    auto target = lookup(hwnd);
    if (target.error) return 0;
    if (!owner) owner = target.window.parent;
    if (owner && owner != target.window.hwnd) target = lookup(owner);
    if (owner && !target.error && target.window.tid == t_self->tid)
        return call_window_proc(c, target.window, message, dc, hwnd,
            [dc, message, done = std::move(done)](Call& next, u64 brush) {
                return done(next, brush ? brush : default_control_brush(dc, message));
            });
    return done(c, default_control_brush(dc, message));
}

NTSYS(NtUserGetControlBrush) {
    return control_color(c, 0, c.arg(0), c.arg(1), c.arg32(2));
}

NTSYS(NtUserGetControlColor) {
    return control_color(c, c.arg(0), c.arg(1), c.arg(2), c.arg32(3));
}

NTSYS(NtUserFillWindow) {
    auto owner = c.arg(0), hwnd = c.arg(1), dc = c.arg(2), brush = c.arg(3);
    if (!dc) return 0;
    // A CTLCOLOR index asks the owner for a brush, even when a dialog
    // erases itself. USER32/UxTheme can supply a tab texture here.
    if (brush >= 7) return erase_background(dc, brush);
    return control_color(c, owner ? owner : hwnd, hwnd, dc, 0x132 + brush,
        [dc](Call&, u64 result) -> u64 { return erase_background(dc, result); });
}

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
    return open_menu(c, *owner, key);
}

u64 context_menu(Call& c, const WindowInfo& window, u64 point) {
    pending_menu_key = 0;
    return call_window_proc(c, window, 0x7b, window.hwnd, point, [](Call&, u64) -> u64 { return 0; });
}

}  // namespace

void observe_removed_message(const PostedMessage& msg) {
    if (msg.message == 8 || ((msg.message == 0x100 || msg.message == 0x104) && msg.wparam != pending_menu_key))
        pending_menu_key = 0;
}

u64 default_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp) {
    if (message >= 0x132 && message <= 0x138) return default_control_brush(wp, message);
    auto& vm = AddressSpace::get();
    switch (message) {
        case 0x20: { // WM_SETCURSOR: ancestors may override the target's class cursor.
            auto hit = i16(lp);
            if (window.parent && !(hit >= 10 && hit <= 17)) {
                auto parent = lookup(window.parent);
                if (!parent.error && parent.window.tid == t_self->tid) {
                    return call_window_proc(c, parent.window, message, wp, lp,
                        [hwnd = window.hwnd, wp, hit](Call&, u64 handled) -> u64 {
                            if (handled) return 1;
                            if (wp != hwnd) return 0;
                            auto target = lookup(hwnd);
                            if (!target.error) default_cursor(target.window, hit);
                            return 0;
                        });
                }
            }
            if (wp == window.hwnd) default_cursor(window, hit);
            return 0;
        }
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
                if (owner && system_close_enabled(*owner) && !(owner->style & 0x08000000))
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
            if (wp == ' ') {
                WindowReply parent;
                auto owner = key_owner(window, parent);
                if (!owner || !(owner->style & 0x80000) || (owner->style & 0x08000000)) return 0;
                if (owner->tid != t_self->tid) return send_remote(c, owner->hwnd, 0x112, 0xf100, wp, false);
                return call_window_proc(c, *owner, 0x112, 0xf100, wp, [](Call&, u64) { return 0; });
            }
            if (wp > ' ' && wp < menu_bar_key) return keyboard_menu(c, window, wp);
            return 0;
        case 0x205: { // WM_RBUTTONUP: lookup requested screen coordinates below.
            auto frame = frame_insets(window);
            u16 x = i64(window.x) + frame.left + i16(lp);
            u16 y = i64(window.y) + frame.top + i16(lp >> 16);
            return context_menu(c, window, x | (u32(y) << 16));
        }
        case 0xa5: // WM_NCRBUTTONUP already uses screen coordinates.
            if ((wp == 2 || wp == 3) && (window.style & 0x80000))
                return open_system_menu(c, window, i16(lp), i16(lp >> 16), false);
            return context_menu(c, window, lp);
        case 0x7b: // WM_CONTEXTMENU preserves the original target and screen point.
            if ((window.style & 0xc0000000u) != 0x40000000u) {
                if (wp != window.hwnd || lp == UINT64_MAX || !(window.style & 0x80000)) return 0;
                int hit = frame_hit_test(window, i16(lp), i16(lp >> 16), frame_visual(window));
                if (hit == 2 || hit == 3) return open_system_menu(c, window, i16(lp), i16(lp >> 16), false);
                return 0;
            }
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
        case 0x7f: { // WM_GETICON returns the window override, not the class fallback.
            if (wp > 2) return 0;
            const auto& w = user_view()->windows[u16(window.hwnd)];
            if (w.handle != window.hwnd) return 0;
            return wp == 1 ? w.large_icon : w.small_icon;
        }
        case 0x80: { // WM_SETICON
            if (wp > 1) return 0;
            WindowRequest req{WindowOp::SetIcon};
            req.window.hwnd = window.hwnd;
            req.index = wp;
            req.value = lp;
            auto reply = client().window(req);
            if (reply.error) return fail(reply.error);
            if (!window.parent && (window.style & 0x10080000) == 0x10080000)
                return paint_frame(c, window, user_view()->foreground == window.hwnd,
                                   [old = reply.value](Call&, u64) { return old; });
            return reply.value;
        }
        case 0x081: return 1; // WM_NCCREATE
        case 0x00f: return default_paint(c, window.hwnd);
        case 0x014: { // WM_ERASEBKGND
            return erase_background(wp, window.class_background);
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
            if (!current.error) return paint_frame(c, current.window, user_view()->foreground == window.hwnd,
                                                   [](Call&, u64) { return 1; });
            return 1;
        }
        default: return frame_proc(c, window, message, wp, lp);
    }
}
}  // namespace messages
}  // namespace nt
