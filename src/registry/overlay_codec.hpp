#pragma once
#include "tree.hpp"

namespace nt::cm {

std::vector<u8> encode_overlay(const Overlay& nodes, u64 next, u64 mount = 0,
                               const Overlay* committed = nullptr);
NTSTATUS replay_mount(std::span<const u8> bytes, Batch& load, u64 root);
NTSTATUS decode_overlay(std::span<const u8> bytes, Batch& batch);

}  // namespace nt::cm
