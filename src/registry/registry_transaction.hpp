#pragma once
#include "nt.hpp"

namespace nt::cm {
NTSTATUS transaction_ref(u64 guest, u64& server);
}  // namespace nt::cm
