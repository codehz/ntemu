#pragma once

#include "syscall.hpp"

namespace nt {

// Called on NtCallbackReturn with the guest result buffer (only valid during
// completion). Its return value becomes the originating syscall's RAX.
using CallbackCompletion = u64 (*)(NTSTATUS status, u64 buffer, u32 length);

// Copies input onto the guest stack. On success the handler must immediately
// return: c.replaced defers its result until completion, not a host stack wait.
NTSTATUS dispatch_user_callback(Call& c, u32 index, const void* input, u32 size, CallbackCompletion complete);

}  // namespace nt
