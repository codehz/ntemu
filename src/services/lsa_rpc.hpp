#pragma once
#include "nt.hpp"
#include <span>

namespace nt {
// GetBinding returns pointers into the caller's address space. Run locally only.
NTSTATUS lsa_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written);
}
