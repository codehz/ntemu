#pragma once
#include "nt.hpp"
#include <span>
#include <unordered_map>

namespace nt {
struct ScmState {
    struct Handle { bool service; u32 access; };
    std::unordered_map<u32, Handle> contexts;
    u64 pid, nonce;
    u32 next_id = 0;
    explicit ScmState(u64 host);
    NTSTATUS invoke(u32 method, std::span<const u8> input, std::span<u8> output, u32& written);
};
NTSTATUS scm_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written);
}
