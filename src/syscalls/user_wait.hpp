#pragma once

#include "nt.hpp"

namespace nt {
struct Call;

// Caller arms and retains the manual-reset queue event throughout the wait.
// Returns a Win32 wait result; the queue occupies index count in wait-any.
u64 wait_user_messages(Call& c, u32 count, u64 handles, u32 milliseconds, u32 flags, int queue_fd);
}  // namespace nt
