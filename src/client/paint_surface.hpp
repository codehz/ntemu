#pragma once
#include "surface.hpp"

namespace nt {
// Surface RPC suffix. Paint completion carries the cookie from BeginPaint.
enum class SurfaceUpdate : u32 { Damage, Frame, End, EndEmpty, Abort };
void finish_surface(const Surface&, SurfaceUpdate, u64 cookie = 0);
}  // namespace nt
