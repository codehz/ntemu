#pragma once
#include "gdi/gdi.hpp"
#include "window_call.hpp"

namespace nt {
u64 paint_frame(Call&, const WindowInfo&, bool active, WindowCompletion done, FrameClip clip = {});
u64 frame_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp);
}  // namespace nt
