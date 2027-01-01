#pragma once
#include "cm.hpp"

namespace nt::cm {
inline constexpr u8 world[] = {1,1,0,0,0,0,0,1,0,0,0,0};
inline constexpr u8 authenticated[] = {1,1,0,0,0,0,0,5,11,0,0,0};
inline constexpr u8 users[] = {1,2,0,0,0,0,0,5,32,0,0,0,33,2,0,0};
inline constexpr u8 admins[] = {1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0};
// S-1-5-5-X-Y is supplied by the logon token, not a static group SID.
inline constexpr u8 logon_prefix[] = {1,3,0,0,0,0,0,5,5,0,0,0};
inline constexpr u8 service_logon[] = {1,1,0,0,0,0,0,5,6,0,0,0};
inline constexpr u32 logon_group = 1u << 5;
std::vector<u8> namespace_key_security();
std::vector<u8> service_profile_security(std::span<const u8> owner);
inline constexpr u32 service_group = 1u << 6;
inline constexpr u32 service_groups = ~(service_group - 1);
static_assert((service_group << kMaxExtraServiceSids) == (1u << 31));
inline u32 service_sid_bit(const ServiceSid& primary, const ExtraServiceSids& extras, std::span<const u8> sid) {
    if (!primary[0] || sid.size() != primary.size()) return 0;
    if (!std::memcmp(primary.data(), sid.data(), sid.size())) return service_group;
    for (u32 i = 0; i < extras.size() && extras[i][0]; ++i)
        if (!std::memcmp(extras[i].data(), sid.data(), sid.size())) return service_group << (i + 1);
    return 0;
}
inline constexpr std::span<const u8> group_sids[] = {world, authenticated, users, admins, service_logon};
// The desktop account is mounted after provisioning. During the private
// setup boot only LocalSystem runs; the profile is not proof of logon.
std::span<const u8> profile_sid();
// Render a binary SID as its S-1-5-21-... text form.
std::u16string sid_text(std::span<const u8> sid);
Subject effective_subject();
bool package_process();
Subject primary_subject();
struct Mapping { u32 read, write, execute, all; };
inline constexpr Mapping file_mapping{0x120089, 0x120116, 0x1200a0, 0x1f01ff};
inline constexpr Mapping event_mapping{0x20001, 0x20002, 0x120000, 0x1f0003};
inline constexpr Mapping directory_mapping{0x20003, 0x2000c, 0x20003, 0xf000f};
inline constexpr Mapping port_mapping{0x20001, 0x20000, 0x20001, 0x1f0001};
NTSTATUS create_port_security(const std::vector<u8>& parent, const std::vector<u8>& supplied,
                              std::vector<u8>& out, const Subject& subject);
std::vector<u8> restricted_directory_security();
std::vector<u8> known_dll_directory_security();
std::vector<u8> rpc_directory_security();
u32 map_access(u32 mask, Mapping mapping);
NTSTATUS create_object_security(std::span<const u8> owner, std::vector<u8>& sd, Mapping mapping,
                                const DefaultDacl& fallback = {}, u32 public_access = 0);
const std::vector<u8>& default_file_security(u8 account = 0);
NTSTATUS access_check(const std::vector<u8>& sd, u32 desired, u32& granted, const Subject& subject, Mapping mapping,
                      std::span<const u8> user = profile_sid(), std::span<const u8> additional_sid = {});
NTSTATUS create_file_security(const std::vector<u8>& parent, const std::vector<u8>& supplied,
                              std::vector<u8>& out, const Subject& subject, bool directory);
inline constexpr NTSTATUS invalid_sd = 0xc0000079;
inline constexpr NTSTATUS invalid_acl = 0xc0000077;
bool valid_dacl(std::span<const u8> acl);
bool valid_security(const std::vector<u8>& sd);
NTSTATUS capture_security(u64 address, std::vector<u8>& out);
NTSTATUS single_allow_sid(const std::vector<u8>& sd, u32 required, std::vector<u8>& sid);
NTSTATUS key_access(const std::vector<u8>& sd, u32 desired, u32& granted, const Subject& subject = {});
NTSTATUS create_security(const std::vector<u8>& parent, const std::vector<u8>& supplied,
                         std::vector<u8>& out, const Subject& subject = {});
NTSTATUS query_security(const std::vector<u8>& sd, u32 info, std::vector<u8>& out);
NTSTATUS set_security(std::vector<u8>& sd, u32 info, const std::vector<u8>& supplied,
                      std::span<const u8> user = profile_sid());
std::span<const u8> subject_sid(const Subject& subject);
}  // namespace nt::cm
