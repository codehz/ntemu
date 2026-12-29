#pragma once
#include "nt.hpp"
#include <span>

namespace nt::lrpc {
NTSTATUS ole_window_rpc(u64 caller, u64 resolver_context, u32 opnum, std::span<const u8> input,
                        std::span<u8> output, u32& written);
}
