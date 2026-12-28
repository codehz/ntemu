#pragma once
#include "window_call.hpp"

namespace nt {
void paint_frame(const WindowInfo& window, bool active = true);
u64 frame_proc(Call& c, const WindowInfo& window, u32 message, u64 wp, u64 lp);
}  // namespace nt
