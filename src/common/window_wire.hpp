#pragma once
#include "window.hpp"
#include "protocol.hpp"

namespace nt::proto {
inline void write_window(BufOut& out, const WindowInfo& w) {
    for (u64 v : {w.hwnd, w.parent, w.owner, w.pid, w.tid, w.instance, w.proc, w.menu, w.userdata}) out.w64(v);
    for (u32 v : {w.atom, w.style, w.exstyle}) out.w32(v);
    for (i32 v : {w.x, w.y, w.width, w.height}) out.wi32(v);
    out.wstr(w.class_name);
    out.wstr(w.title);
}

inline WindowInfo read_window(BufIn& in) {
    WindowInfo w;
    for (auto p : {&w.hwnd, &w.parent, &w.owner, &w.pid, &w.tid, &w.instance, &w.proc, &w.menu, &w.userdata})
        *p = in.r64();
    for (auto p : {&w.atom, &w.style, &w.exstyle}) *p = in.r32();
    for (auto p : {&w.x, &w.y, &w.width, &w.height}) *p = in.ri32();
    w.class_name = in.rstr();
    w.title = in.rstr();
    return w;
}
}  // namespace nt::proto
