#pragma once
#include "syscall.hpp"
#include "dpi.hpp"

namespace nt {
struct WindowInfo;

u32 resolve_initial_bounds(WindowInfo& w);
u64 show_window(Call&, u64 hwnd, int command);
}
