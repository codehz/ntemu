#pragma once
#include "nt.hpp"
#include "window.hpp"
#include "cursor.hpp"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <string_view>

namespace nt {
enum class WindowRole : u32 { Normal, Dialog, Utility, Menu, Combo, Tooltip, DragImage };
constexpr bool temporary(WindowRole role) {
    return role == WindowRole::Menu || role == WindowRole::Combo || role == WindowRole::Tooltip ||
           role == WindowRole::DragImage;
}
// Local SOCK_SEQPACKET protocol. Pixels carries a shared backing-store fd;
// x,y and wp,lp bound the changed region. Coordinates are surface-local.
struct DisplayPacket {
    static constexpr u32 DevicePixels = 1; // Output geometry is not compositor-logical.
    static constexpr u32 Reproject = 2; // Scale: host DPI changed even for fixed-resolution clients.
    static constexpr u32 CaptionAlpha = 1; // Pixels: premultiplied top corners, XRGB elsewhere.
    static constexpr u32 LayeredAlpha = 2; // Pixels: premultiplied ARGB throughout.
    // Cursor: sealed ARGB fd; wp identifies the frame, lp the animation (0 for still), x/y the hotspot.
    static constexpr u32 BitmapCursor = 2;
    enum Kind : u32 { Show, Hide, Pixels, Move, Resize, Configure, Message, Scale, Output,
                      Capture, CaptureLost, Stack, Activate, Warp, Clipboard, DragCursor, HostDrop, Composition,
                      Cursor }; // wp: IDC ordinal (0 hides); flags: override host resize edges
    static constexpr u32 DragSurface = 2, DragOutside = 4; // Message: compositor DND coordinates
    Kind kind;
    WindowRole role;
    u64 hwnd, owner;
    u64 projection, generation, revision;
    i32 root_x, root_y;
    u32 flags;
    i32 x, y, width, height;
    u32 style, exstyle, message, scale;
    u32 render_dpi = 96;
    FrameMode frame_mode{}; // Show: geometry policy. Pixels: completed nonclient paint.
    u32 frame_color{}; // Pixels: straight ARGB, premultiplied only at presentation.
    u32 layer_flags, color_key, alpha, shaped, count;
    WindowRect region[kMaxWindowRects];
    u64 wp, lp;
    WindowRect caret{};
    u32 caret_mask{};
    char title[512], app[128];

    bool transparent_tooltip() const { return role == WindowRole::Tooltip && (exstyle & 0x20); }
};
// Clipboard is session-wide. revision echoes the latest guest publication;
// wp is total UTF-16 units including NUL (zero releases), lp the chunk offset.
constexpr size_t clipboard_limit = 59000 / sizeof(char16_t);
inline bool clipboard_enabled(bool wayland = false) {
    auto value = std::getenv(wayland ? "NTEMU_WAYLAND_CLIPBOARD" : "NTEMU_X11_CLIPBOARD");
    return value && value[0] == '1' && !value[1];
}
template<class Send> void clipboard_send(std::u16string_view text, u64 revision, Send send) {
    DisplayPacket p{};
    p.kind = DisplayPacket::Clipboard;
    p.revision = revision;
    p.wp = text.size();
    do {
        p.count = std::min(text.size(), sizeof(p.region) / (sizeof(char16_t)));
        if (p.count) std::memcpy(p.region, text.data(), p.count * sizeof(char16_t));
        send(p);
        text.remove_prefix(p.count);
        p.lp += p.count;
    } while (!text.empty());
}
inline bool clipboard_receive(const DisplayPacket& p, std::u16string& buffer) {
    if (!p.lp) buffer.clear();
    if (p.wp > clipboard_limit || p.lp != buffer.size() || p.lp + p.count > p.wp ||
        p.count > sizeof(p.region) / (sizeof(char16_t))) return false;
    buffer.resize(p.lp + p.count);
    std::memcpy(buffer.data() + p.lp, p.region, p.count * sizeof(char16_t));
    return buffer.size() == p.wp && (buffer.empty() || !buffer.back());
}
void display_send(const DisplayPacket&);

constexpr size_t drag_limit = sizeof(DisplayPacket::region);
inline bool host_drag_enabled() {
    auto value = std::getenv("NTEMU_HOST_DRAG");
    return value && !std::strcmp(value, "1");
}

inline void host_drop(const DisplayPacket& win, i32 x, i32 y, std::string_view uris) {
    if (!host_drag_enabled() || uris.empty() || uris.size() > drag_limit) return;
    DisplayPacket p{};
    p.kind = DisplayPacket::HostDrop;
    p.hwnd = win.hwnd;
    p.projection = win.projection;
    p.x = x;
    p.y = y;
    p.count = uris.size();
    std::memcpy(p.region, uris.data(), p.count);
    display_send(p);
}
}  // namespace nt
