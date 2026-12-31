#pragma once
#include "nt.hpp"
#include <string_view>

namespace nt {
struct ImageInfo;

// Build the process activation context from the image's embedded manifest
// and map it as a read-only guest view. Returns 0 when there is no manifest
// or the manifest cannot be generated (see SxsStatus::cant_gen). Applies
// the manifest's DPI declaration with set_manifest_dpi(); the guest's own
// encoding and binding live in sxs.hpp.
u64 process_activation_context(u64 base, const ImageInfo& image, std::u16string_view source);
}  // namespace nt
