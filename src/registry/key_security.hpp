#pragma once
#include "cm.hpp"

namespace nt::cm {
inline constexpr u8 kUserSid[] = {
    1,5,0,0,0,0,0,5,21,0,0,0,0x73,0xa5,0x90,0x52,0xd7,0x4e,0x9c,0xb3,
    0x84,0x2b,0xe1,0x8d,0xe8,3,0,0
};
inline constexpr u8 world[] = {1,1,0,0,0,0,0,1,0,0,0,0};
inline constexpr u8 authenticated[] = {1,1,0,0,0,0,0,5,11,0,0,0};
inline constexpr u8 users[] = {1,2,0,0,0,0,0,5,32,0,0,0,33,2,0,0};
inline constexpr u8 admins[] = {1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0};
// The single interactive logon is shared by the console user's processes.
// Its S-1-5-5-X-Y SID is distinct from both the account and the session ID.
inline constexpr u8 console_logon[] = {1,3,0,0,0,0,0,5,5,0,0,0,0,0,0,0,0,0x10,0,0};
inline constexpr u32 logon_group = 1u << 4;
inline constexpr std::span<const u8> group_sids[] = {world, authenticated, users, admins, console_logon};
// Cached at first use from the instance's account.sid file (28-byte binary
// SID, e.g. the Administrator account's S-1-5-21-...-500). Falls back to
// kUserSid when the file is absent, unreadable, or not exactly one SID.
// Metadata only: never authority on its own. Do not read the environment
// here on every call; the result is cached for the process lifetime.
std::span<const u8> profile_sid();
// Render a binary SID as its S-1-5-21-... text form.
std::u16string sid_text(std::span<const u8> sid);
Subject effective_subject();
struct Mapping { u32 read, write, execute, all; };
inline constexpr Mapping file_mapping{0x120089, 0x120116, 0x1200a0, 0x1f01ff};
inline constexpr Mapping event_mapping{0x20001, 0x20002, 0x120000, 0x1f0003};
u32 map_access(u32 mask, Mapping mapping);
NTSTATUS create_event_security(std::span<const u8> owner, std::vector<u8>& sd, bool notification = false);
const std::vector<u8>& default_file_security();
NTSTATUS access_check(const std::vector<u8>& sd, u32 desired, u32& granted, Subject subject, Mapping mapping,
                      std::span<const u8> user = profile_sid());
NTSTATUS create_file_security(const std::vector<u8>& parent, const std::vector<u8>& supplied,
                              std::vector<u8>& out, Subject subject, bool directory);
inline constexpr NTSTATUS invalid_sd = 0xc0000079;
bool valid_security(const std::vector<u8>& sd);
NTSTATUS capture_security(u64 address, std::vector<u8>& out);
NTSTATUS single_allow_sid(const std::vector<u8>& sd, u32 required, std::vector<u8>& sid);
NTSTATUS key_access(const std::vector<u8>& sd, u32 desired, u32& granted, Subject subject = {});
NTSTATUS create_security(const std::vector<u8>& parent, const std::vector<u8>& supplied,
                         std::vector<u8>& out, Subject subject = {});
NTSTATUS query_security(const std::vector<u8>& sd, u32 info, std::vector<u8>& out);
NTSTATUS set_security(std::vector<u8>& sd, u32 info, const std::vector<u8>& supplied,
                      std::span<const u8> user = profile_sid());
std::span<const u8> subject_sid(Subject subject);
}  // namespace nt::cm
