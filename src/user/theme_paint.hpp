#pragma once
#include "gdi/gdi.hpp"
#include "window_call.hpp"
#include "surface.hpp"
#include <vector>

namespace nt {
// Coordinates are in the target window DC, not screen coordinates.
struct ThemePart {
    int part, state, left, top, right, bottom;
};
struct ThemeInk {
    u32 normal, hot, disabled, disabled_hot;
};
using ThemeCompletion = std::function<u64(Call&, const ThemeInk*)>;
bool theme_available();
FrameMode frame_visual(const WindowInfo& w);
u64 theme_module();
// Axis-relative geometry, with the button and thumb lengths in window pixels.
struct ScrollLayout {
    int button, start, length;
    bool enabled;
    bool operator==(const ScrollLayout&) const = default;
};
u64 paint_scroll_theme(Call&, const WindowInfo&, u64 dc, bool vertical, const WindowRect& bounds,
                       ScrollLayout, int pressed, WindowCompletion);
u64 theme_control(Call&, const WindowInfo&, WindowCompletion);
u64 paint_menu_theme(Call&, const std::shared_ptr<Surface>&, u32 dpi,
                     const std::vector<ThemePart>&, ThemeCompletion, FrameClip clip = {});
}  // namespace nt
