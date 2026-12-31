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
    size_t first; // First item of this popup column or menu bar line.
    bool custom; // MFT_OWNERDRAW or HBMMENU_CALLBACK
    struct Size { int width, height; } size[4]{};
    int width = 0, height = 0;
    int columns[4]{}; // UAH maxima on the first item of each popup column.
    WindowRect rect{}; // Relative to the content origin, without frame padding.
};
struct MenuLayout {
    std::vector<MenuRow> rows;
    bool themed = false;
    bool custom = false;
    int width = 0, height = 0;
    int hit(int x, int y) const {
        for (size_t i = 0; i < rows.size(); ++i) {
            auto r = rows[i].rect;
            if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) return int(i);
        }
        return -1;
    }
};
using MenuMeasuredLayout = std::shared_ptr<const MenuLayout>;
using MenuLayoutCompletion = std::function<u64(Call&, std::shared_ptr<MenuLayout>)>;
u64 measure_menu_theme(Call&, const WindowInfo&, u64 hwnd, u64 menu, std::vector<MenuRow>, MenuLayoutCompletion);
struct MenuPaintState {
    int selected;
    bool cues;
    bool active = true;
    int scroll = 0;
};
// The owner receives UAH item messages. The popup owns its DC and nonclient
// border; it has no application window procedure.
u64 paint_menu_items(Call&, const WindowInfo& owner, const std::shared_ptr<Surface>&, u64 menu,
                     MenuMeasuredLayout, bool themed, WindowRect bounds, MenuPaintState, WindowCompletion,
                     FrameClip clip = {}, u32 dc = 0);
} // namespace nt
