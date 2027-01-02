#pragma once
#include "nt.hpp"

namespace nt::condrv {
inline constexpr u32 Submit = 1, Take = 2;
inline constexpr u32 EndTask = 3, RegisterControl = 4, Detach = 5, InputEvent = 6;
inline constexpr u32 Cancel = 7, ReleaseLaunch = 8;
inline constexpr u32 InlineLimit = 48 * 1024;
inline constexpr u32 max_transfer = 16u << 20;
} // namespace nt::condrv
