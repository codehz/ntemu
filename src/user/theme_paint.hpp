#pragma once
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
u64 paint_scroll_theme(Call&, const WindowInfo&, u64 dc, bool vertical, const ThemePart& bounds,
                       int start, int length, int pressed, WindowCompletion);
u64 theme_control(Call&, const WindowInfo&, WindowCompletion);
u64 paint_theme(Call&, const std::shared_ptr<Surface>&, u32 dpi, bool caption,
                const std::vector<ThemePart>&, ThemeCompletion);
}  // namespace nt
