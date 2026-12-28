#pragma once
#include "nt.hpp"
#include "window.hpp"

namespace nt {
enum class WindowRole : u32 { Normal, Dialog, Utility, Menu, Combo, Tooltip };
constexpr bool temporary(WindowRole role) {
    return role == WindowRole::Menu || role == WindowRole::Combo || role == WindowRole::Tooltip;
}
// Local SOCK_SEQPACKET protocol. Pixels carries a shared backing-store fd;
// x,y and wp,lp bound the changed region. Coordinates are surface-local.
struct DisplayPacket {
    enum Kind : u32 { Show, Hide, Pixels, Move, Resize, Configure, Message, Scale, Output,
                      Capture, CaptureLost, Stack, Activate, Warp };
    Kind kind;
    WindowRole role;
    u64 hwnd, owner;
    u64 projection, generation, revision;
    i32 root_x, root_y;
    u32 flags;
    i32 x, y, width, height;
    u32 style, exstyle, message, scale;
    u32 layer_flags, color_key, alpha, shaped, count;
    WindowRect region[kMaxWindowRects];
    u64 wp, lp;
    char title[512], app[128];
};
void display_send(const DisplayPacket&);
}  // namespace nt
