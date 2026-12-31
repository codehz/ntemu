#pragma once
#include "abi/environment.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "window_call.hpp"

namespace nt::messages {
inline u64 fail(u32 error, u64 result = 0) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return result;
}

inline WindowReply lookup(u64 hwnd, u32 flags = 0) {
    WindowRequest request{};
    request.op = WindowOp::Lookup;
    request.window.hwnd = hwnd;
    request.flags = flags;
    return client().window(request);
}

u64 post(u32 tid, u32 message, u64 wparam, u64 lparam, u64 hwnd = 0);
u64 offer_host_drag(Call& c, u64 capture, u64 origin, u64 previous);
u64 receive_drop(Call& c, const PostedMessage& msg, WindowCompletion done);
u64 send_remote(Call& c, u64 hwnd, u32 message, u64 wp, u64 lp, bool status_only, WindowCompletion done = {});
u64 default_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp);
void observe_removed_message(const PostedMessage& msg);
bool has_message_filter();
u64 filter_menu_message(Call&, const PostedMessage&, WindowCompletion);
}  // namespace nt::messages
