#pragma once
#include "nt.hpp"

namespace nt {
bool attach_user_desktop(u64 teb);
void set_user_desktop(u64 teb, bool input);
struct UserShared;
const UserShared* user_view();
NTSTATUS connect_user(u64 info, u32 size);
}  // namespace nt
