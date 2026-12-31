// Server snapshots are immutable. Local token handles retain separate adjustment state.
#pragma once
#include "nt.hpp"

namespace nt {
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
};
static_assert(sizeof(LogonToken) == 104);
}
