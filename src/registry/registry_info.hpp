#pragma once

#include <span>
#include <vector>

#include "registry.hpp"

namespace nt::cm {

inline constexpr char16_t branding_info[] = u"Kernel-BrandingInfo";
// Display metadata only. Zero means the image has no usable branding ID.
u32 branding_id(const RegValue& policy);

// Query semantics. On success or either short-buffer status out holds the
// entire record; out.size() is ResultLength. Invalid classes clear out.
// Overflow returns only the KeyName length if it fits. Value queries and
// enumerations return the available prefix without splitting a name WCHAR.
NTSTATUS key_info(u32 cls, const RegKeyInfo& key, u32 len, std::vector<u8>& out);
NTSTATUS value_info(u32 cls, const RegValue& value, u32 len, std::vector<u8>& out);

struct MultipleEntry {
    u32 data_len;
    u32 data_off;
    u32 type;
};

// Already resolved values in request order. Offsets are DWORD-aligned from
// out.data(), with zero gaps and no trailing rounding. BUFFER_OVERFLOW leaves
// both outputs complete for sizing; publish guest entries/data only on success.
// Empty requests and lengths not representable by ULONG clear both outputs.
NTSTATUS multiple_info(std::span<const RegValue> values, u32 len,
                       std::vector<MultipleEntry>& entries, std::vector<u8>& out);

}  // namespace nt::cm
