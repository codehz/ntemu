#pragma once

#include "nt.hpp"

namespace nt {

inline constexpr u8 kLocalSystemSid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};

// New consoles are allocated after the target session and token are bound.
enum class NewConsole : u8 { None, Hidden, Windowed };

// Internal --child ABI: inherited memfd containing a double-NUL terminated UTF-16 block.
constexpr int kChildEnvironmentFd = 3;
constexpr size_t kMaxEnvironmentBytes = 32 * 1024 * 1024;

}  // namespace nt
