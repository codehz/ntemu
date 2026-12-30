#pragma once
#include "gdi/gdi.hpp"
#include <cairo/cairo.h>
#include "window_call.hpp"
#include "surface.hpp"
#include <vector>

namespace nt {
struct MenuLabel {
    std::u16string caption, shortcut;
    int mnemonic = -1;
    explicit MenuLabel(std::u16string_view raw);
    bool operator==(const MenuLabel&) const = default;
};
struct MenuRun {
    std::u16string text;
    int x, y;
    u32 color;
    bool enabled, selected;
    int underline = -1;
};
using MenuMeasured = std::function<u64(Call&, int caption, int shortcut, int height)>;
u64 measure_menu(Call&, MenuLabel label, MenuMeasured done);
void clip_menu(cairo_t*, const FrameClip&);
u64 paint_menu_text(Call&, std::shared_ptr<Surface>, bool frame, u32 dpi, std::vector<MenuRun>,
                    u32 popup_border, WindowCompletion done, FrameClip clip = {});
} // namespace nt
