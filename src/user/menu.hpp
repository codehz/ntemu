#pragma once
#include "window_call.hpp"

#include "surface.hpp"
namespace nt {
u64 draw_menu(Call&, const WindowInfo&, std::shared_ptr<Surface>, WindowCompletion);
// Mouse: key == 0 and screen x. Keyboard: bare activation or a mnemonic.
constexpr u32 menu_bar_key = 0xffff;
u64 open_menu(Call& c, const WindowInfo& w, int x, u32 key = 0);
bool valid_menu(u64 handle);
}  // namespace nt
