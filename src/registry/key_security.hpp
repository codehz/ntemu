#pragma once
#include "cm.hpp"

namespace nt::cm {
inline constexpr u8 kUserSid[] = {
    1,5,0,0,0,0,0,5,21,0,0,0,0x73,0xa5,0x90,0x52,0xd7,0x4e,0x9c,0xb3,
    0x84,0x2b,0xe1,0x8d,0xe8,3,0,0
};
inline constexpr NTSTATUS invalid_sd = 0xc0000079;
bool valid_security(const std::vector<u8>& sd);
NTSTATUS capture_security(u64 address, std::vector<u8>& out);
NTSTATUS key_access(const std::vector<u8>& sd, u32 desired, u32& granted);
NTSTATUS create_security(const std::vector<u8>& parent, const std::vector<u8>& supplied, std::vector<u8>& out);
NTSTATUS query_security(const std::vector<u8>& sd, u32 info, std::vector<u8>& out);
NTSTATUS set_security(std::vector<u8>& sd, u32 info, const std::vector<u8>& supplied);
}  // namespace nt::cm
