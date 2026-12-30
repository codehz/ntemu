#pragma once
#include "nt.hpp"
#include <string_view>

namespace nt {
struct ImageInfo;

// Each result is an independent, read-only section view. The guest's
// activation context destructor releases it with NtUnmapViewOfSection.
u64 build_activation_context(std::string_view xml, std::u16string_view source, std::u16string_view directory);
u64 process_activation_context(u64 base, const ImageInfo& image, std::u16string_view source);
}  // namespace nt
