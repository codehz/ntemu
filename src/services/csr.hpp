#pragma once
#include "nt.hpp"

namespace nt {
void csr_init();
NTSTATUS csr_send(u64 send, u64 recv);
NTSTATUS csr_connect(u64 object_id, u64 out, u64 view, u64 sv, u64 mml, u64 info, u64 length);

}  // namespace nt
