#pragma once
#include "nt.hpp"
#include <vector>

namespace nt {
enum class SxsStatus : u32 { ok = 0, cant_gen = 0xc0150002 };
SxsStatus build_activation_data(std::string_view xml, std::u16string_view source, std::u16string_view directory,
                                const std::string& store, std::vector<u8>& data, u32& dpi);
} // namespace nt
