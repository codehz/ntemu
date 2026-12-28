#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

enum Input : u32 { Focus, Capture, Active, Cursor, Key, Keyboard };

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

WindowReply query(u32 index, u32 value = 0) {
    WindowRequest request{WindowOp::Input};
    request.index = index;
    request.value = value;
    return client().window(request);
}

// Win11 USER32 reads focus and activation directly through Win32ClientInfo.
struct ClientInput {
    u64 reserved[4], focus, active;
};
thread_local ClientInput cached;

void refresh() {
    cached.focus = query(Focus).value;
    cached.active = query(Active).value;
    *gp<u64>(t_self->teb + 0x860) = reinterpret_cast<u64>(&cached);
}

u64 change(Input index, u64 hwnd, bool boolean = false) {
    WindowRequest request{WindowOp::Input};
    request.index = index;
    request.flags = 1;
    request.window.hwnd = hwnd;
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    if (index != Capture) refresh();
    return boolean ? 1 : result.value;
}

NTSYS(NtUserSetFocus) { return change(Focus, c.arg(0)); }
NTSYS(NtUserSetCapture) { return change(Capture, c.arg(0)); }
NTSYS(NtUserReleaseCapture) { return change(Capture, 0, true); }
NTSYS(NtUserSetActiveWindow) { return change(Active, c.arg(0)); }
NTSYS(NtUserSetForegroundWindow) { return change(Active, c.arg(0), true); }
NTSYS(NtUserGetForegroundWindow) { return query(Active).value; }

struct CursorPoint { i32 x, y; };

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
    request.flags = 1;
    request.window.x = c.arg32(0);
    request.window.y = c.arg32(1);
    auto result = client().window(request);
    return result.error ? fail(result.error) : 1;
}

NTSYS(NtUserGetKeyState) { return query(Key, c.arg32(0)).value; }
NTSYS(NtUserGetAsyncKeyState) { return query(Key, c.arg32(0)).value & 0x8000; }

NTSYS(NtUserGetKeyboardState) {
    if (!AddressSpace::get().writable(c.arg(0), 256)) return fail(998);
    auto result = query(Keyboard);
    if (result.error) return fail(result.error);
    if (result.window.title.size() != 128) return fail(13);
    std::memcpy(gp<void>(c.arg(0)), result.window.title.data(), 256);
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
    return result.error ? fail(result.error) : 1;
}

// The host already translated physical events with the seat's XKB state;
// TranslateMessage reports key messages without generating duplicate chars.
NTSYS(NtUserTranslateMessage) {
    if (!AddressSpace::get().readable(c.arg(0), 48)) return fail(998);
    u32 message = *gp<u32>(c.arg(0) + 8);
    return message == 0x100 || message == 0x101 || message == 0x104 || message == 0x105;
}

}  // namespace

u64 input_state(u32 index) { return query(index).value; }

void input_message(PostedMessage& msg) {
    if (msg.message == 6 || msg.message == 7 || msg.message == 8) refresh();
    if (msg.message != 0x2e0 || !msg.wparam || msg.lparam) return;
    // WM_DPICHANGED carries a pointer, so materialize the server's current
    // suggested bounds in this thread rather than passing an IPC address.
    WindowRequest request{WindowOp::Lookup};
    request.window.hwnd = msg.hwnd;
    auto result = client().window(request);
    if (result.error) return;
    const auto& w = result.window;
    static thread_local i32 bounds[4];
    bounds[0] = w.x;
    bounds[1] = w.y;
    bounds[2] = w.x + w.width;
    bounds[3] = w.y + w.height;
    msg.lparam = reinterpret_cast<u64>(bounds);
}

}  // namespace nt
