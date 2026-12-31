#pragma once
#include "abi/csr_layout.hpp"
#include <span>
#include "nt.hpp"

namespace nt {
// Session 0 places its Win32 objects directly under the NT root.
inline std::u16string session_prefix(u32 id) {
    return id ? u"\\Sessions\\" + widen(std::to_string(id)) : std::u16string{};
}
inline std::u16string csr_section_name(const std::u16string& prefix) {
    return prefix + u"\\Windows\\SharedSection";
}
inline bool csr_endpoint(std::u16string_view name) {
    return name == u"\\WINDOWS\\APIPORT" || name == u"\\SESSIONS\\1\\WINDOWS\\APIPORT";
}
int csr_create_section(const std::u16string& base_dir);
u64 csr_blob(std::span<const u8> data);
NTSTATUS csr_sxs_input(struct Ipc& io);
NTSTATUS csr_sxs_output(struct Ipc& io);
NTSTATUS csr_finish(u64 port, struct Ipc& io);
struct SxsInput {
    u16 format;
    u8 kind;
    u8 reserved[5];
    UnicodeString path;
    u64 file, section, address, size;
};
static_assert(sizeof(SxsInput) == 0x38);
struct SxsRequest {
    u32 flags;
    u16 architecture, reserved;
    UnicodeString languages;
    SxsInput manifest, config;
    UnicodeString directory, application;
    u64 reserved2, resource, output;
};
static_assert(offsetof(SxsRequest, output) == 0xb8);

}  // namespace nt
