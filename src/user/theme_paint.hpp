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
    struct Size { int width, height; } size[4]{};
    int width = 0, height = 0;
};
struct MenuLayout {
    std::vector<MenuRow> rows;
    int columns[4]{};
    int width = 0, height = 0;
};
using MenuMeasuredLayout = std::shared_ptr<const MenuLayout>;
using MenuLayoutCompletion = std::function<u64(Call&, MenuMeasuredLayout)>;
u64 measure_menu_theme(Call&, const WindowInfo&, u64 hwnd, u64 menu, std::vector<MenuRow>, MenuLayoutCompletion);
struct MenuPaintState {
    int selected;
    bool cues;
    bool active = true;
};
// The owner receives UAH item messages. The popup owns its DC and nonclient
// border; it has no application window procedure.
u64 paint_menu_theme(Call&, const WindowInfo& owner, const std::shared_ptr<Surface>&, u64 menu,
                     MenuMeasuredLayout, WindowRect bounds, MenuPaintState, WindowCompletion,
                     FrameClip clip = {}, u32 dc = 0);
} // namespace nt
