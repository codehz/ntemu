#pragma once
#include <vector>
#include "nt.hpp"

namespace nt {
enum class FrameMode : u32 { Classic, Basic, Composited };

enum ClipboardInput : i32 {
    ClipOpen = 6, ClipClose, ClipEmpty, ClipSet, ClipGet, ClipAvailable,
    ClipCount, ClipEnum, ClipOwner, ClipWindow, ClipSequence
};

// WindowOp::Input, index 3. The lower selectors handle position and tracking.
enum CursorRequest : u32 { CursorGet = 5, CursorSet, CursorDefault, CursorShow };

enum class WindowOp : u32 {
    Create, Lookup, Destroy, Children, Enumerate, Find, GetLong, SetLong,
    GetProp, SetProp, RemoveProp, SetText, SetParent, Position, Display, Input, Monitor, Ready,
    SetLayered, SetRegion, SetDialog, CreateCaret, DestroyCaret, ShowCaret, HideCaret,
    SetCaretPos, GetCaretPos, SetCaretBlink, GetCaretBlink, SetScroll, SetIcon, SetHelpId,
    // 32 and 33 were the private Shell folder operations.
    TakeHostDrop = 34, GetPlacement, SetPlacement, GetCallProc, SetDarkCaption, MenuRows
};

constexpr u32 kMaxWindowRects = 64;
struct WindowRect { i32 left, top, right, bottom; };

// Win32 WINDOWPLACEMENT. Only placement operations carry this payload;
// the WindowInfo alongside it always describes the live window.
struct WindowPlacement {
    u32 length, flags, show;
    i32 min_x, min_y, max_x, max_y;
    WindowRect normal;
};
static_assert(sizeof(WindowPlacement) == 44);
constexpr u32 wpf_set_min_position = 1, wpf_restore_maximized = 2;

struct WindowInfo {
    u64 hwnd = 0, parent = 0, owner = 0, pid = 0, tid = 0, instance = 0, proc = 0, menu = 0, userdata = 0;
    u32 atom = 0, style = 0, exstyle = 0;
    u32 fnid = 0, class_style = 0;
    u32 dpi = 96, dpi_context = 0;
    u32 menu_rows = 1; // Menu bar lines for w.menu; server-derived, at least one.
    u64 class_instance = 0;
    u64 activation_context = 0;
    bool common_control = false;
    bool dark_caption = false;
    u64 class_small_icon = 0, class_large_icon = 0, class_cursor = 0, class_background = 0;
    u64 class_menu = 0; // Resource ID only; named menus stay in the registering process.
    u32 class_extra = 0, window_extra = 0; // Public byte counts, excluding internal storage.
    i32 x = 0, y = 0, width = 0, height = 0;
    std::u16string class_name, title;
    u32 layer_flags = 0, color_key = 0, alpha = 255;
    bool shaped = false; // An explicit empty shape hides the whole window.
    std::vector<WindowRect> region;
};

struct WindowRequest {
    WindowOp op;
    WindowInfo window{};
    u64 value = 0;
    i32 index = 0;
    u32 flags = 0;
    std::u16string name{};
    WindowPlacement placement{};
};

struct WindowReply {
    u32 error = 0;
    WindowInfo window{};
    u64 value = 0;
    std::vector<u64> handles;
    WindowPlacement placement{};
};

}  // namespace nt
