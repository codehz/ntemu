#pragma once
#include <memory>
#include <string>
#include <string_view>
#include "nt.hpp"

namespace nt {

struct WindowClass {
    u64 proc, instance;
    u32 atom, style;
    std::u16string name;
    u32 class_extra, extra_bytes;
    u64 icon, cursor, background, small_icon;
    u64 menu_ansi, menu_wide;
    u16 fnid;
    bool common_control;
};

// Keep this reference until the HWND is destroyed. A nonzero atom selects by ID.
std::shared_ptr<WindowClass> find_window_class(std::u16string_view name, u32 atom, u64 instance);

} // namespace nt
