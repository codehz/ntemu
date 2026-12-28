#pragma once
#include "syscall.hpp"

namespace nt {
u64 show_window(Call&, u64 hwnd, int command);
}
