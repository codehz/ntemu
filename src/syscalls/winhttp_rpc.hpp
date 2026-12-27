#pragma once
#include "nt.hpp"
#include <span>

namespace nt {
NTSTATUS winhttp_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written);
}
