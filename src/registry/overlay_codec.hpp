#pragma once
#include "tree.hpp"

namespace nt::cm {

std::vector<u8> encode_overlay(const Overlay& nodes, u64 next);
NTSTATUS decode_overlay(std::span<const u8> bytes, Batch& batch);

}  // namespace nt::cm
