#pragma once
#include "ipc.hpp"
#include <span>

namespace nt {
struct ScmState;
NTSTATUS lsa_policy_rpc(ScmState& state, u32 method, std::span<const u8> input, std::span<u8> output, u32& written);
NTSTATUS lsa_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written,
                 std::span<const u8> caller_sid, ReplyAllocation& allocation);
}
