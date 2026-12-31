#pragma once
#include "nt.hpp"

namespace nt {
u64 attach_user_thread();
bool message_pump_hooked();
u32 sent_message_flags();
u32 last_message_time();
}  // namespace nt
