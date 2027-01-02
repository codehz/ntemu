#pragma once
#include "gdi/gdi.hpp"
#include "window_call.hpp"

namespace nt {
bool managed_caption(const WindowInfo&);
u64 paint_native_frame(Call&, const WindowInfo&, bool active, WindowCompletion done, FrameClip clip);
u64 frame_motion(Call&, u64 hwnd, u32 hit);
u64 track_caption_button(Call&, const WindowInfo&, int hit, u64 point);
u64 track_caption_context(Call&, const WindowInfo&);
u64 keyboard_move_size(Call&, const WindowInfo&, bool sizing);
u64 paint_frame(Call&, const WindowInfo&, bool active, WindowCompletion done, FrameClip clip = {});
u64 frame_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp);
}  // namespace nt
