#pragma once
#include "nt.hpp"
#include <string_view>

namespace nt {
u32 resolve_pac(std::u16string_view pac_url, std::u16string_view target_url, std::u16string& result);
}
