#pragma once
#include "nt.hpp"

namespace nt {
u64 init_gdi();
u64 acquire_dc(u64 hwnd, bool window);
void clip_dc(u64 dc, int left, int top, int right, int bottom);
bool release_dc(u64 dc);
bool set_update_region(u64 handle, i32 left, i32 top, i32 right, i32 bottom);
u64 default_control_brush(u64 dc, u32 message);
}  // namespace nt
