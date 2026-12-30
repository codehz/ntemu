#pragma once

#include "nt.hpp"

namespace nt::policy {

// Builds the first- or second-stage sealed SystemPolicyInformation answer.
// Returns the number of bytes written, or zero when the output capacity is too
// small.
u32 build_answer(u8* out, u32 capacity, const u8* request, u32 requestLength) noexcept;

}  // namespace nt::policy
