#pragma once
#include "window.hpp"
#include "protocol.hpp"

namespace nt::proto {
inline void write_window(BufOut& out, const WindowInfo& w, bool binding = true) {
    for (u64 v : {w.hwnd, w.parent, w.owner, w.pid, w.tid, w.instance, w.proc, w.menu, w.userdata}) out.w64(v);
    for (u32 v : {w.atom, w.style, w.exstyle, w.fnid, w.class_style}) out.w32(v);
    out.w32(w.dpi);
    out.w32(w.menu_rows);
    out.w32(w.dpi_context);
    out.w64(w.class_instance);
    if (binding) {
        out.w64(w.activation_context);
        out.w32(w.common_control);
    }
    for (u64 v : {w.class_small_icon, w.class_large_icon, w.class_cursor, w.class_background, w.class_menu})
        out.w64(v);
    out.w32(w.class_extra);
    out.w32(w.window_extra);
    for (i32 v : {w.x, w.y, w.width, w.height}) out.wi32(v);
    out.wstr(w.class_name);
    out.wstr(w.title);
    for (u32 v : {w.layer_flags, w.color_key, w.alpha, u32(w.shaped)}) out.w32(v);
    out.w32(w.region.size());
    if (w.region.size() <= kMaxWindowRects)
        for (auto r : w.region)
            for (i32 v : {r.left, r.top, r.right, r.bottom}) out.wi32(v);
}

inline WindowInfo read_window(BufIn& in, bool binding = true) {
    WindowInfo w;
    for (auto p : {&w.hwnd, &w.parent, &w.owner, &w.pid, &w.tid, &w.instance, &w.proc, &w.menu, &w.userdata})
        *p = in.r64();
    for (auto p : {&w.atom, &w.style, &w.exstyle, &w.fnid, &w.class_style}) *p = in.r32();
    w.dpi = in.r32();
    w.menu_rows = in.r32();
    w.dpi_context = in.r32();
    if (!w.menu_rows || w.menu_rows > 128) in.ok = false;
    if (!w.dpi || w.dpi > 65535) in.ok = false;
    w.class_instance = in.r64();
    if (binding) {
        w.activation_context = in.r64();
        w.common_control = in.r32() != 0;
    }
    for (auto p : {&w.class_small_icon, &w.class_large_icon, &w.class_cursor, &w.class_background, &w.class_menu})
        *p = in.r64();
    w.class_extra = in.r32();
    w.window_extra = in.r32();
    for (auto p : {&w.x, &w.y, &w.width, &w.height}) *p = in.ri32();
    w.class_name = in.rstr();
    w.title = in.rstr();
    w.layer_flags = in.r32();
    w.color_key = in.r32();
    w.alpha = in.r32();
    w.shaped = in.r32() != 0;
    auto count = in.r32();
    if (count > kMaxWindowRects || (!w.shaped && count)) in.ok = false;
    while (in.ok && count--) {
        WindowRect r{in.ri32(), in.ri32(), in.ri32(), in.ri32()};
        if (r.left >= r.right || r.top >= r.bottom || r.left < -0x4000000 || r.top < -0x4000000 ||
            r.right >= 0x4000000 || r.bottom >= 0x4000000) in.ok = false;
        w.region.push_back(r);
    }
    return w;
}

inline void write_placement(BufOut& out, const WindowPlacement& p) {
    out.w32(p.flags);
    out.w32(p.show);
    for (i32 v : {p.min_x, p.min_y, p.max_x, p.max_y,
                  p.normal.left, p.normal.top, p.normal.right, p.normal.bottom}) out.wi32(v);
}

inline WindowPlacement read_placement(BufIn& in) {
    return {sizeof(WindowPlacement), in.r32(), in.r32(), in.ri32(), in.ri32(), in.ri32(), in.ri32(),
            {in.ri32(), in.ri32(), in.ri32(), in.ri32()}};
}
}  // namespace nt::proto
