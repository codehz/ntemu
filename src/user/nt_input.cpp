#include "abi/environment.hpp"
#include <cstring>
#include "boot.hpp"
#include "dpi.hpp"
#include "kernel_client.hpp"
#include "keyboard.hpp"
#include "syscall.hpp"
#include "message_internal.hpp"
#include "user_thread.hpp"
#include "user_cursor.hpp"
#include "vm.hpp"
#include "window_call.hpp"

namespace nt {
namespace {

enum Input : u32 { Focus, Capture, Active, Cursor, Key, Keyboard };

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

WindowReply query(u32 index, u32 value = 0) {
    WindowRequest request{WindowOp::Input};
    if (index == Cursor) request.window.dpi = current_dpi();
    request.index = index;
    request.value = value;
    return client().window(request);
}

// Win11 USER32 reads focus and activation directly through Win32ClientInfo.
struct ClientInput {
    u32 reserved[7], pump_hooks;
    u64 focus, active;
};
static_assert(offsetof(ClientInput, pump_hooks) == 0x1c && offsetof(ClientInput, focus) == 0x20);
thread_local ClientInput cached;
thread_local u32 modifiers;

void refresh() {
    auto snapshot = query(Focus);
    cached.focus = snapshot.value;
    cached.active = snapshot.window.hwnd;
    *gp<u64>(t_self->teb + teb::InputCache) = reinterpret_cast<u64>(&cached);
}

NTSYS(NtUserDoInitMessagePumpHook) {
    attach_user_thread();
    refresh();
    ++cached.pump_hooks;
    return 1;
}

NTSYS(NtUserDoUninitMessagePumpHook) {
    if (!cached.pump_hooks) return 0;
    --cached.pump_hooks;
    return 1;
}

u64 change(Input index, u64 hwnd, bool boolean = false, Call* capture_call = nullptr) {
    WindowRequest request{WindowOp::Input};
    request.index = index;
    request.flags = 1;
    request.window.hwnd = hwnd;
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    if (index != Capture) refresh();
    if (capture_call && result.window.hwnd)
        return messages::offer_host_drag(*capture_call, hwnd, result.window.hwnd, result.value);
    return boolean ? 1 : result.value;
}

WindowReply lookup(u64 hwnd) {
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = hwnd;
    return client().window(req);
}

NTSYS(NtUserSetFocus) {
    u64 next = c.arg(0);
    if (next) {
        auto target = lookup(next);
        if (target.error) return fail(target.error);
        if (target.window.tid != t_self->tid) return fail(5);
        if (target.window.style & 0x08000000) return fail(87);
    }
    WindowRequest request{WindowOp::Input};
    request.index = Focus;
    request.flags = 1;
    request.window.hwnd = next;
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    refresh();
    u64 old = result.value;
    if (old == next) return old;
    auto gained = [old, next](Call& call, u64) {
        // WM_KILLFOCUS may redirect focus or destroy the new window.
        if (!next || query(Focus).value != next) return old;
        auto target = lookup(next);
        if (target.error) return old;
        return call_window_proc(call, target.window, 7, old, 0, [old](Call&, u64) { return old; });
    };
    if (old) {
        auto previous = lookup(old);
        if (!previous.error && previous.window.tid == t_self->tid)
            return call_window_proc(c, previous.window, 8, next, 0, gained);
    }
    return gained(c, 0);
}
NTSYS(NtUserSetCapture) {
    return change(Capture, c.arg(0), false, &c);
}
NTSYS(NtUserReleaseCapture) { return change(Capture, 0, true); }
NTSYS(NtUserSetActiveWindow) { return change(Active, c.arg(0)); }
NTSYS(NtUserSetForegroundWindow) { return change(Active, c.arg(0), true); }
NTSYS(NtUserGetForegroundWindow) { return query(Active).value; }

u64 cursor_request(CursorRequest action, u64 value = 0) {
    WindowRequest request{WindowOp::Input};
    request.index = Cursor;
    request.flags = action;
    request.value = value;
    auto reply = client().window(request);
    return reply.error ? fail(reply.error) : reply.value;
}

NTSYS(NtUserGetCursor) { return cursor_request(CursorGet); }
NTSYS(NtUserSetCursor) { return cursor_request(CursorSet, c.arg(0)); }
NTSYS(NtUserShowCursor) { return cursor_request(CursorShow, c.arg32(0)); }

struct CursorPoint { i32 x, y; };

// No DirectComposition input sinks are published. This is a BOOL query:
// a nonzero NTSTATUS would report a hit and suppress HWND hit testing.
NTSYS(NtUserCompositionInputSinkLuidFromPoint) { return 0; }

NTSYS(NtUserWindowFromPoint) {
    WindowRequest request{WindowOp::Input};
    request.index = Cursor;
    request.flags = 2;
    request.window.dpi = current_dpi();
    request.window.x = i32(c.arg32(0));
    request.window.y = i32(c.arg(0) >> 32);
    return client().window(request).value;
}

NTSYS(NtUserGetCursorPos) {
    if (!AddressSpace::get().writable(c.arg(0), sizeof(CursorPoint))) return fail(998);
    auto result = query(Cursor);
    if (result.error) return fail(result.error);
    *gp<CursorPoint>(c.arg(0)) = {result.window.x, result.window.y};
    return 1;
}

NTSYS(NtUserSetCursorPos) {
    WindowRequest request{WindowOp::Input};
    request.index = Cursor;
    request.window.dpi = current_dpi();
    request.flags = 1;
    request.window.x = c.arg32(0);
    request.window.y = c.arg32(1);
    auto result = client().window(request);
    return result.error ? fail(result.error) : 1;
}

NTSYS(NtUserTrackMouseEvent) {
    struct TrackMouseEvent {
        u32 size, flags;
        u64 hwnd;
        u32 hover_time, padding;
    };
    static_assert(sizeof(TrackMouseEvent) == 24);
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(TrackMouseEvent))) return fail(998);
    auto* event = gp<TrackMouseEvent>(c.arg(0));
    if (event->size != sizeof(*event) || (event->flags & ~0xc0000013u)) return fail(87);
    bool query = event->flags & 0x40000000;
    if (query && !vm.writable(c.arg(0), sizeof(*event))) return fail(998);
    WindowRequest request{WindowOp::Input};
    request.index = Cursor;
    request.flags = 4;
    request.window.hwnd = event->hwnd;
    request.value = event->flags;
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    if (query) *event = {sizeof(*event), u32(result.value), result.window.hwnd, 0, 0};
    return 1;
}

NTSYS(NtUserGetKeyState) {
    u32 key = c.arg32(0);
    if (auto bit = keyboard::modifier_bit(key); modifiers && bit) return modifiers & bit ? 0x8000 : 0;
    return query(Key, key).value;
}
NTSYS(NtUserGetAsyncKeyState) { return query(Key, c.arg32(0)).value & 0x8000; }

NTSYS(NtUserGetKeyboardState) {
    if (!AddressSpace::get().writable(c.arg(0), 256)) return fail(998);
    auto result = query(Keyboard);
    if (result.error) return fail(result.error);
    if (result.window.title.size() != 128) return fail(13);
    std::memcpy(gp<void>(c.arg(0)), result.window.title.data(), 256);
    if (modifiers) {
        auto* keys = gp<u8>(c.arg(0));
        for (u32 vk = 16; vk <= 18; ++vk) keys[vk] = modifiers & keyboard::modifier_bit(vk) ? 128 : 0;
        for (u32 vk = 0xa0; vk <= 0xa5; ++vk) keys[vk] = modifiers & keyboard::modifier_bit(vk) ? 128 : 0;
    }
    return 1;
}

NTSYS(NtUserSetKeyboardState) {
    if (!AddressSpace::get().readable(c.arg(0), 256)) return fail(998);
    WindowRequest request{WindowOp::Input};
    request.index = Keyboard;
    request.flags = 1;
    request.window.title.resize(128);
    std::memcpy(request.window.title.data(), gp<void>(c.arg(0)), 256);
    auto result = client().window(request);
    if (!result.error) modifiers = 0;
    return result.error ? fail(result.error) : 1;
}

// Host XKB supplies layout-dependent text. Defer Ctrl+A..Z until here:
// a consumed accelerator must not also send WM_CHAR to the focused edit.
NTSYS(NtUserTranslateMessage) {
    if (!AddressSpace::get().readable(c.arg(0), 48)) return fail(998);
    u32 message = *gp<u32>(c.arg(0) + 8);
    if ((message == 0x100 || message == 0x104) && modifiers) {
        u32 text = *gp<u32>(c.arg(0) + 44);
        if (text && text <= 0x10ffff) {
            auto post_unit = [&](u32 ch) {
                QueueRequest post{QueueOp::Post};
                post.msg = {message + 2, 0, ch, *gp<u64>(c.arg(0) + 24), *gp<u64>(c.arg(0))};
                return ok(client().user_queue(post).status);
            };
            if (text <= 0xffff) return post_unit(text);
            text -= 0x10000;
            return post_unit(0xd800 + (text >> 10)) && post_unit(0xdc00 + (text & 1023));
        }
    }
    // Posted key messages lack the display's XKB translation.
    if (message == 0x104 && !modifiers) {
        u64 vk = *gp<u64>(c.arg(0) + 16), lp = *gp<u64>(c.arg(0) + 24);
        if ((lp & (1u << 29)) && (vk == ' ' || (vk >= 'A' && vk <= 'Z'))) {
            QueueRequest post{QueueOp::Post};
            post.msg = {0x106, 0, vk, lp, *gp<u64>(c.arg(0))};
            return ok(client().user_queue(post).status);
        }
    }
    if (message == 0x100 && (modifiers & 24) == 8) {
        u64 vk = *gp<u64>(c.arg(0) + 16);
        if (vk >= 'A' && vk <= 'Z') {
            QueueRequest post{QueueOp::Post};
            post.msg = {0x102, 0, vk - 'A' + 1, *gp<u64>(c.arg(0) + 24), *gp<u64>(c.arg(0))};
            return ok(client().user_queue(post).status);
        }
    }
    // TranslateMessageEx flag 2 asks whether a character was posted, not
    // merely whether the input was a key. The caller dispatches other keys.
    return !(c.arg32(1) & 2) && (message == 0x100 || message == 0x101 || message == 0x104 || message == 0x105);
}

}  // namespace

void default_cursor(const WindowInfo& w, int hit) {
    if (hit == 1) {
        if (w.class_cursor) cursor_request(CursorDefault, w.class_cursor);
        return;
    }
    // HTLEFT..HTBOTTOMRIGHT. The host keeps its directional edge cursor
    // while GetCursor reports the matching Windows bidirectional handle.
    static constexpr u32 sizes[] = {32644, 32644, 32645, 32642, 32643, 32645, 32643, 32642};
    auto id = hit >= 10 && hit <= 17 ? sizes[hit - 10] : 32512;
    if (auto handle = client().system_icon(1, id)) cursor_request(CursorDefault, handle);
}

u64 input_state(u32 index) { return query(index).value; }
void refresh_input() { refresh(); }
bool message_pump_hooked() { return cached.pump_hooks != 0; }

u32 accelerator_modifiers() {
    if (modifiers) return modifiers & 28;
    auto state = query(Keyboard);
    if (state.window.title.size() != 128) return UINT32_MAX;
    auto* keys = reinterpret_cast<const u8*>(state.window.title.data());
    return (keys[16] >> 7) * 4 | (keys[17] >> 7) * 8 | (keys[18] >> 7) * 16;
}

void input_message(PostedMessage& msg) {
    if (msg.message >= 0x100 && msg.message <= 0x109) modifiers = msg.cookie & 0x7fd;
    if (msg.message == 8) modifiers = 0;
    if (msg.message == 6 || msg.message == 7 || msg.message == 8) refresh();
}

}  // namespace nt
