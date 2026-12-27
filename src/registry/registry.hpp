#pragma once
#include <string>
#include <vector>

#include "nt.hpp"

namespace nt {

// SID used by the token emulation and the per-user hive mount under \REGISTRY\USER.
inline constexpr const char16_t* kCurrentUserSid = u"S-1-5-21-1385211251-3013365463-2380344196-1000";

struct RegValue {
    u64 id = 0;
    std::u16string name;
    u32 type = 0;
    std::vector<u8> data;
};

struct RegKeyInfo {
    u64 id = 0;
    std::u16string name;
    std::u16string path;
    u64 last_write = 0;
    std::u16string class_name;
    u32 name_bytes = 0;
    u32 subkeys = 0;
    u32 values = 0;
    u32 max_name_len = 0;
    u32 max_class_len = 0;
    u32 max_value_name_len = 0;
    u32 max_value_data_len = 0;
    bool hive_root = false;
};

}  // namespace nt
