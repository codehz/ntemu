#pragma once
#include <functional>
#include "syscall.hpp"
#include "window.hpp"

namespace nt {
using WindowCompletion = std::function<u64(Call&, u64)>;
u64 destroy_window(Call& c, u64 hwnd);
void attach_control_state();
void release_control_state(u64 hwnd);
void refresh_input();
u64 control_font();
void publish_control_bytes(u64 hwnd, u32 offset, u32 size, u64 value);
u64 paint_serial();
u64 default_paint(Call&, u64 hwnd);
u64 send_paint(Call&, u64 hwnd);
u64 dispatch_sent_message(Call& c, const struct QueueReply& reply, WindowCompletion done);
u64 notify_host_position(Call&, const WindowInfo&, bool moved, bool resized, WindowCompletion);
struct SavedWindowDpi {
    u32* field;
    u32 raw_context, monitor_dpi;
    void restore() const;
};
SavedWindowDpi enter_window_dpi(const WindowInfo& window);
u64 call_window_proc(Call& c, const WindowInfo& window, u32 message, u64 wparam, u64 lparam, WindowCompletion done);
}  // namespace nt
