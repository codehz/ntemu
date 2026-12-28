#pragma once

#include "nt.hpp"

namespace nt {

struct File;

struct PipePeek {
    u32 state, available, messages, first_length;
};

NTSTATUS pipe_message_try(File& f, u64 buf, u32 len, bool writing, u32& done);
NTSTATUS pipe_peek(File& f, PipePeek& out, u32 capacity, u32& copied);

}  // namespace nt
