#pragma once
#include "window_call.hpp"

struct _cairo;
namespace nt {
void draw_menu(_cairo* cr, const WindowInfo& w);
// Mouse: key == 0 and screen x. Keyboard: bare activation or a mnemonic.
constexpr u32 menu_bar_key = 0xffff;
u64 open_menu(Call& c, const WindowInfo& w, int x, u32 key = 0);
bool valid_menu(u64 handle);
u64 dispatch_sent_message(Call& c, const struct PostedMessage& msg, WindowCompletion done);
}  // namespace nt
