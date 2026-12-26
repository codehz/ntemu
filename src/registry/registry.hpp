// SQLite-backed Windows registry store. Base hives are parsed from the extracted
// Windows root (regf format) and imported once into a per-root SQLite database.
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
    std::u16string name;       // key's own name (basic/node), e.g. Select; ROOT for hive roots
    std::u16string path;       // full NT path, e.g. \REGISTRY\MACHINE\SYSTEM\Select
    u64 last_write = 0;        // FILETIME
    std::u16string class_name;
    u32 name_bytes = 0;        // bytes of name (when enumerated this is the enum name)
    u32 subkeys = 0;
    u32 values = 0;
    u32 max_name_len = 0;         // bytes
    u32 max_class_len = 0;        // bytes
    u32 max_value_name_len = 0;   // bytes
    u32 max_value_data_len = 0;   // bytes
    bool hive_root = false;
};

// Opens the SQLite registry for the current root, creating and importing it on first use.
void registry_init(const std::string& root);
void registry_shutdown();
const char* registry_db_path();

NTSTATUS registry_open(const std::u16string& path, RegKeyInfo& info);
NTSTATUS registry_get_key(u64 key_id, RegKeyInfo& info);
NTSTATUS registry_key_path(u64 key_id, std::u16string& path);
NTSTATUS registry_create(const std::u16string& path, const std::u16string& class_name, RegKeyInfo& info,
                         bool& created);
NTSTATUS registry_create_child(u64 parent_id, const std::u16string& path, const std::u16string& class_name,
                               RegKeyInfo& info, bool& created);
NTSTATUS registry_delete_key(u64 key_id);
NTSTATUS registry_delete_key_path(const std::u16string& path);
NTSTATUS registry_delete_value(u64 key_id, const std::u16string& value_name);
NTSTATUS registry_set_value(u64 key_id, const std::u16string& value_name, u32 type, const void* data, u32 len);
NTSTATUS registry_get_value(u64 key_id, const std::u16string& value_name, RegValue& out);
NTSTATUS registry_enum_key(u64 key_id, u32 index, RegKeyInfo& out);
NTSTATUS registry_enum_value(u64 key_id, u32 index, RegValue& out);
NTSTATUS registry_rename_key(u64 key_id, const std::u16string& new_name, std::u16string& new_path);
NTSTATUS registry_flush();

}  // namespace nt
