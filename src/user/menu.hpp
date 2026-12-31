#pragma once
#include "gdi/gdi.hpp"
#include "window_call.hpp"

#include "surface.hpp"
namespace nt {
u64 load_menu_resource(Call&, u64 module, u64 name, WindowCompletion);
u64 draw_menu(Call&, const WindowInfo&, bool active, std::shared_ptr<Surface>, WindowCompletion, FrameClip clip = {});
// Mouse: key == 0 and a screen point. Keyboard: bare activation or a mnemonic.
constexpr u32 menu_bar_key = 0xffff;
u64 open_menu(Call& c, const WindowInfo& w, u32 key, int x = 0, int y = 0);
u64 open_system_menu(Call&, const WindowInfo&, int screen_x, int screen_y, bool keyboard);
void forget_system_menu(u64 hwnd);
bool system_close_enabled(const WindowInfo&);
bool valid_menu(u64 handle);
bool menu_cancelled();
}  // namespace nt
