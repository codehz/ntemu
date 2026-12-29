#pragma once
#include "nt.hpp"

namespace nt {
// Session 0 places its Win32 objects directly under the NT root.
inline std::u16string session_prefix(u32 id) {
    return id ? u"\\Sessions\\" + widen(std::to_string(id)) : std::u16string{};
}
inline std::u16string csr_section_name(const std::u16string& prefix) {
    return prefix + u"\\Windows\\SharedSection";
}
inline constexpr u64 csr_section_size = 0x10000;
int csr_create_section(const std::u16string& base_dir);
bool attach_user_desktop(u64 teb);
void set_user_desktop(u64 teb, bool input);
struct UserShared;
const UserShared* user_view();
NTSTATUS csr_send(u64 send, u64 recv, u64 length);
NTSTATUS csr_connect(u64 object_id, u64 out, u64 view, u64 sv, u64 mml, u64 info, u64 length);

}  // namespace nt
