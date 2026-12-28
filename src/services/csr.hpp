#pragma once
#include "nt.hpp"

namespace nt {
inline constexpr char16_t csr_section_name[] = u"\\Sessions\\1\\Windows\\SharedSection";
inline constexpr u64 csr_section_size = 0x10000;
int csr_create_section();
NTSTATUS csr_send(u64 send, u64 recv, u64 length);
NTSTATUS csr_connect(u64 object_id, u64 out, u64 view, u64 sv, u64 mml, u64 info, u64 length);

}  // namespace nt
