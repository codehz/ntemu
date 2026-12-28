#pragma once
#include "scm_rpc.hpp"

namespace nt {
NTSTATUS service_control(ScmState& state, u32 method, std::span<const u8> input,
                         std::span<u8> output, u32& written);
NTSTATUS dispatcher_call(ScmState& state, u32 method, std::span<const u8> input,
                         std::span<u8> output, u32& written);
NTSTATUS next_control(u64 caller, std::span<u8> output, u32& written);
} // namespace nt
