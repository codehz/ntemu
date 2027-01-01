// Server snapshots are immutable. Local token handles retain separate adjustment state.
#pragma once
#include "nt.hpp"
#include "restrictions.hpp"
#include <cstring>
#include <array>

namespace nt {
// Group bits 0..5 are fixed groups and the logon SID, bit 6 is the
// launched service. Shared host members occupy consecutive higher bits.
inline constexpr u32 kMaxExtraServiceSids = 25;
using ServiceSid = std::array<u8, 32>;
using ExtraServiceSids = std::array<ServiceSid, kMaxExtraServiceSids>;

// A brokered launch names a live token handle in SCM or DcomLaunch, never a caller-supplied SID.
struct ServicePrimary {
    u64 handle = 0;
    u32 privileges = 0, available_privileges = 0;
    u32 activation = 0;  // Pending caller request, mutually exclusive with a primary handle.
};

// A child can request less authority from its own logon. No caller-supplied
// identity, logon ID, session or token object is accepted on this path.
struct ChildFilter {
    u32 groups, available_groups, privileges, available_privileges;
    TokenRestrictions restrictions;
    DefaultDacl default_dacl{};
    u32 integrity = 0x2000;
    std::array<u64, 6> package_objects{};
};

// Fixed-size token projection for a local account. No guest pointers or
// authentication material cross this boundary.
struct LogonToken {
    u64 authentication_id, token_id;
    u32 groups, available_groups, privileges, available_privileges;
    u32 kind;
    u16 level;
    u16 mandatory_policy;
    u8 sid[28], logon_sid[20];
    u64 origin;
    u32 session, integrity;
    ServiceSid service_sid{};
    ExtraServiceSids extra_sids{};
    TokenRestrictions restrictions{};

    bool system_account() const {
        constexpr u8 system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
        return kind == 1 && authentication_id == 0x3e7 && !std::memcmp(sid, system, sizeof(system));
    }

    // A service logon has a shorter SID than a SAM account. Validate the
    // entire well-known SID and LUID pair, not just the last subauthority.
    u32 service_account() const {
        constexpr u8 prefix[] = {1, 1, 0, 0, 0, 0, 0, 5};
        if (kind != 1 || std::memcmp(sid, prefix, sizeof(prefix)) || sid[9] || sid[10] || sid[11]) return 0;
        if ((sid[8] == 19 && authentication_id == 0x3e5) ||
            (sid[8] == 20 && authentication_id == 0x3e4)) return sid[8];
        return 0;
    }
};
static_assert(sizeof(LogonToken) == 1504);
}
