#pragma once
#include <memory>
#include "nt.hpp"

namespace nt {
// Frame completion carries this in place of a BeginPaint cookie. A partial
// redraw (e.g. a button hover) must not change the backing store's format.
enum class FrameAlpha : u64 { Unchanged, Opaque, Corners, CompositedActive, CompositedInactive };
// Surface RPC suffix. Paint completion carries the cookie from BeginPaint.
// Menu completion carries the opaque MENU_POPUPBORDERS color, or zero on fallback.
enum class SurfaceUpdate : u32 { Damage, Frame, End, EndEmpty, Abort, Menu, Layered };
struct Surface {
    u64 hwnd;
    int width, height;
    u32* pixels;
    u64 generation;
    FrameAlpha frame_alpha = FrameAlpha::Unchanged;
    ~Surface();
};
std::shared_ptr<Surface> surface(u64 hwnd);
void present(const Surface&, int x, int y, int width, int height);
}  // namespace nt
