#pragma once
#include <memory>
#include "window.hpp"

namespace nt {
u64 init_gdi();
u64 acquire_region_dc(u64 hwnd, u32 region, u32 flags);
u64 acquire_dc(u64 hwnd, bool window);
struct QueueReply;
QueueReply begin_dc_paint(u64 dc);
bool dc_painted(u64 dc);
// Null means the whole window. A snapshot survives reentrant guest callbacks.
using FrameClip = std::shared_ptr<const std::vector<WindowRect>>;
FrameClip frame_clip(u64 region, const WindowRect& window);
void clip_dc(u64 dc, const FrameClip& clip);
void clip_dc(u64 dc, int left, int top, int right, int bottom);
bool release_dc(u64 dc, bool end_paint = false);
bool set_update_region(u64 handle, i32 left, i32 top, i32 right, i32 bottom);
u64 default_control_brush(u64 dc, u32 message);
bool erase_background(u64 dc, u64 brush);
void paint_child_border(u64 hwnd, int width, int height, int border, u32 exstyle, const FrameClip& clip);
}  // namespace nt
