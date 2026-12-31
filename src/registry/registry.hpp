#pragma once
#include <string>
#include <vector>

#include "nt.hpp"

namespace nt {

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
