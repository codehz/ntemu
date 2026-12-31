#pragma once
#include "gdi/gdi.hpp"
#include "window_call.hpp"
#include "surface.hpp"
#include <vector>

namespace nt {
bool theme_available();
FrameMode frame_visual(const WindowInfo& w);
u64 theme_module();

struct MenuRow {
    u32 id, state;
    u64 data;
    WindowRect rect;
};
// The owner receives UAH item messages. The popup owns its DC and nonclient
// border; it has no application window procedure.
u64 paint_menu_theme(Call&, const WindowInfo& owner, const std::shared_ptr<Surface>&, u64 menu,
                     std::vector<MenuRow>, WindowCompletion, FrameClip clip = {}, u32 dc = 0);
} // namespace nt
